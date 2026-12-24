//! Worker process side of the extension protocol.
//!
//! The worker is started with the fixed argument `--extension-worker`. It
//! reads only the framed protocol on stdin, writes protocol frames on stdout
//! and never opens extension files or other user data.

use super::guest::Guest;
use super::protocol::{self, ErrorCode, HostFrame, WorkerFrame, sha256};
use std::io::{self, Read, Write};

pub fn worker_main() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    serve(&mut reader, &mut writer)
}

enum State {
    AwaitHello,
    AwaitLoad {
        id: String,
        generation: u64,
        last_request_id: u64,
    },
    Loaded {
        id: String,
        generation: u64,
        last_request_id: u64,
        guest: Guest,
        events: Vec<u8>,
    },
}

/// Serve one extension worker session on the given streams.
pub fn serve<R: Read, W: Write>(reader: &mut R, writer: &mut W) -> i32 {
    let mut state = State::AwaitHello;
    loop {
        let payload = match read_frame(reader) {
            Ok(Some(payload)) => payload,
            Ok(None) => return 0,
            Err(_) => return 1,
        };
        let frame = match protocol::decode_host(&payload) {
            Ok(frame) => frame,
            Err(_) => return 1,
        };
        match frame {
            HostFrame::Hello(env) => {
                let State::AwaitHello = state else {
                    let _ = send(writer, &WorkerFrame::error(env, ErrorCode::BadProtocol, "unexpected Hello"));
                    return 1;
                };
                if send(writer, &WorkerFrame::HelloAck(env.clone())).is_err() {
                    return 1;
                }
                state = State::AwaitLoad {
                    id: env.id,
                    generation: env.generation,
                    last_request_id: env.request_id,
                };
            }
            HostFrame::Load(header) => {
                let State::AwaitLoad {
                    id,
                    generation,
                    last_request_id,
                } = state
                else {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(header.env, ErrorCode::BadProtocol, "Load is out of order"),
                    );
                    return 1;
                };
                if header.env.id != id
                    || header.env.generation != generation
                    || header.env.request_id <= last_request_id
                {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(header.env, ErrorCode::BadProtocol, "Load identity or request order is invalid"),
                    );
                    return 1;
                }
                let len = header.wasm_len as usize;
                let mut wasm = vec![0u8; len];
                if reader.read_exact(&mut wasm).is_err() {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(header.env, ErrorCode::BadMessage, "module bytes are missing"),
                    );
                    return 1;
                }
                let env = header.env.clone();
                let request_id = env.request_id;
                let actual = super::folder::hex_bytes(&sha256(&wasm));
                if actual != header.sha256 {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(env, ErrorCode::Abi, "module digest does not match"),
                    );
                    return 1;
                }
                let guest = match Guest::validate(&wasm) {
                    Ok(guest) => guest,
                    Err(_) => {
                        let _ = send(
                            writer,
                            &WorkerFrame::error(env, ErrorCode::Abi, "module does not match the v1 contract"),
                        );
                        return 1;
                    }
                };
                let value = match guest.call(None, 0) {
                    Ok(value) => value,
                    Err(err) => {
                        let code = if is_invalid_value(&err) {
                            ErrorCode::BadValue
                        } else {
                            ErrorCode::InitFailed
                        };
                        let _ = send(
                            writer,
                            &WorkerFrame::error(env, code, "kibo_init failed"),
                        );
                        return 1;
                    }
                };
                if send(writer, &WorkerFrame::Ready { env, value }).is_err() {
                    return 1;
                }
                state = State::Loaded {
                    id,
                    generation,
                    last_request_id: request_id,
                    guest,
                    events: header.events,
                };
            }
            HostFrame::Update {
                env,
                event,
                current,
            } => {
                let State::Loaded {
                    id,
                    generation,
                    last_request_id,
                    guest,
                    events,
                } = &mut state
                else {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(env, ErrorCode::BadProtocol, "Update is out of order"),
                    );
                    return 1;
                };
                if env.id != *id
                    || env.generation != *generation
                    || env.request_id <= *last_request_id
                {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(env, ErrorCode::BadProtocol, "Update identity or request order is invalid"),
                    );
                    return 1;
                }
                *last_request_id = env.request_id;
                if !events.contains(&event) {
                    if send(
                        writer,
                        &WorkerFrame::error(env, ErrorCode::UnknownEvent, "event is not declared by this extension"),
                    )
                    .is_err()
                    {
                        return 1;
                    }
                    continue;
                }
                match guest.call(Some(event), current) {
                    Ok(value) => {
                        if send(writer, &WorkerFrame::Value { env, value }).is_err() {
                            return 1;
                        }
                    }
                    Err(err) => {
                        let code = if is_invalid_value(&err) {
                            ErrorCode::BadValue
                        } else {
                            ErrorCode::UpdateFailed
                        };
                        if send(
                            writer,
                            &WorkerFrame::error(env, code, "kibo_update failed"),
                        )
                        .is_err()
                        {
                            return 1;
                        }
                    }
                }
            }
            HostFrame::Shutdown(env) => {
                let State::Loaded {
                    id,
                    generation,
                    last_request_id,
                    ..
                } = &mut state
                else {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(env, ErrorCode::BadProtocol, "Shutdown is out of order"),
                    );
                    return 1;
                };
                if env.id != *id
                    || env.generation != *generation
                    || env.request_id <= *last_request_id
                {
                    let _ = send(
                        writer,
                        &WorkerFrame::error(env, ErrorCode::BadProtocol, "Shutdown identity or request order is invalid"),
                    );
                    return 1;
                }
                *last_request_id = env.request_id;
                if send(writer, &WorkerFrame::Stopped(env)).is_err() {
                    return 1;
                }
                return 0;
            }
        }
    }
}

fn is_invalid_value(err: &anyhow::Error) -> bool {
    err.to_string().contains("invalid value")
}

fn send<W: Write>(writer: &mut W, frame: &WorkerFrame) -> io::Result<()> {
    let bytes = protocol::encode_worker(frame)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    writer.write_all(&bytes)?;
    writer.flush()
}

fn read_frame<R: Read>(reader: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    let mut read = 0;
    while read < header.len() {
        match reader.read(&mut header[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated frame length")),
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let len = protocol::decode_len(header)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Convenience for tests and embedders: perform one full worker session on
/// in-memory bytes and return (exit code, stdout bytes).
pub fn run_bytes(input: &[u8]) -> (i32, Vec<u8>) {
    let mut reader = input;
    let mut output = Vec::new();
    let code = serve(&mut reader, &mut output);
    (code, output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extensions::protocol::{Envelope, HostFrame, LoadHeader, decode_worker, encode_host};
    use crate::extensions::folder::digest;

    fn guest_wasm() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (func (export "kibo_init") (result i32) i32.const 0)
                (func (export "kibo_update") (param i32 i32) (result i32)
                    local.get 0
                    i32.const 1
                    i32.eq
                    if (result i32)
                        local.get 1
                        i32.const 1
                        i32.add
                    else
                        local.get 0
                        i32.const 2
                        i32.eq
                        if (result i32)
                            local.get 1
                            i32.const 1
                            i32.sub
                        else
                            i32.const 0
                        end
                    end))"#,
        )
        .unwrap()
    }

    fn env(request: u64) -> Envelope {
        Envelope::new("local.counter", 7, request).unwrap()
    }

    fn push_host(input: &mut Vec<u8>, frame: &HostFrame) {
        input.extend_from_slice(&encode_host(frame).unwrap());
    }

    fn session_input(wasm: &[u8]) -> Vec<u8> {
        let mut input = Vec::new();
        push_host(&mut input, &HostFrame::Hello(env(1)));
        let load = LoadHeader::new(env(2), vec![1, 2, 3], wasm).unwrap();
        push_host(&mut input, &HostFrame::Load(load));
        input.extend_from_slice(wasm);
        push_host(
            &mut input,
            &HostFrame::Update {
                env: env(3),
                event: 1,
                current: 0,
            },
        );
        push_host(
            &mut input,
            &HostFrame::Update {
                env: env(4),
                event: 2,
                current: 1,
            },
        );
        push_host(&mut input, &HostFrame::Shutdown(env(5)));
        input
    }

    fn frames(mut bytes: &[u8]) -> Vec<WorkerFrame> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            let len = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            let payload = &bytes[4..4 + len];
            out.push(decode_worker(payload).unwrap());
            bytes = &bytes[4 + len..];
        }
        out
    }

    #[test]
    fn completes_hello_load_update_and_shutdown() {
        let wasm = guest_wasm();
        let input = session_input(&wasm);
        let (code, output) = run_bytes(&input);
        assert_eq!(code, 0);
        assert_eq!(
            frames(&output),
            vec![
                WorkerFrame::HelloAck(env(1)),
                WorkerFrame::Ready { env: env(2), value: 0 },
                WorkerFrame::Value { env: env(3), value: 1 },
                WorkerFrame::Value { env: env(4), value: 0 },
                WorkerFrame::Stopped(env(5)),
            ]
        );
    }

    #[test]
    fn rejects_bad_module_digest_kibo_abi_and_bad_events() {
        // Wrong digest: same length module bytes with one flipped byte.
        let wasm = guest_wasm();
        let mut bad = Vec::new();
        push_host(&mut bad, &HostFrame::Hello(env(1)));
        let load = LoadHeader::new(env(2), vec![1, 2, 3], &wasm).unwrap();
        assert_eq!(load.events, vec![1, 2, 3]);
        push_host(&mut bad, &HostFrame::Load(load));
        let mut corrupt = wasm.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        bad.extend_from_slice(&corrupt);
        let (code, output) = run_bytes(&bad);
        assert_eq!(code, 1);
        let out_frames = frames(&output);
        assert!(matches!(out_frames.last(), Some(WorkerFrame::Error { code: ErrorCode::Abi, .. })));

        // Module that violates the ABI (imports forbidden).
        let bad_wasm = wat::parse_str(r#"(module (import "env" "f" (func)) (func (export "kibo_init") (result i32) i32.const 0) (func (export "kibo_update") (param i32 i32) (result i32) local.get 1))"#).unwrap();
        let mut input = Vec::new();
        push_host(&mut input, &HostFrame::Hello(env(1)));
        let load = LoadHeader::new(env(2), vec![1], &bad_wasm).unwrap();
        push_host(&mut input, &HostFrame::Load(load));
        input.extend_from_slice(&bad_wasm);
        let (code, output) = run_bytes(&input);
        assert_eq!(code, 1);
        let out_frames = frames(&output);
        assert!(matches!(
            out_frames.last(),
            Some(WorkerFrame::Error { code: ErrorCode::Abi, .. })
        ));

        // Events: unknown event errors but worker stays alive; then valid update works.
        let wasm = guest_wasm();
        let mut input = Vec::new();
        push_host(&mut input, &HostFrame::Hello(env(1)));
        let load = LoadHeader::new(env(2), vec![1], &wasm).unwrap();
        push_host(&mut input, &HostFrame::Load(load));
        input.extend_from_slice(&wasm);
        push_host(&mut input, &HostFrame::Update { env: env(3), event: 2, current: 5 });
        push_host(&mut input, &HostFrame::Update { env: env(4), event: 1, current: 5 });
        push_host(&mut input, &HostFrame::Shutdown(env(5)));
        let (code, output) = run_bytes(&input);
        assert_eq!(code, 0);
        let out_frames = frames(&output);
        assert!(matches!(
            &out_frames[2],
            WorkerFrame::Error { code: ErrorCode::UnknownEvent, env: got, .. } if *got == env(3)
        ));
        assert!(matches!(out_frames[3], WorkerFrame::Value { value: 6, .. }));

        // Out-of-order request id is fatal.
        let mut input = Vec::new();
        push_host(&mut input, &HostFrame::Hello(env(1)));
        push_host(&mut input, &HostFrame::Load(LoadHeader::new(env(2), vec![1], &wasm).unwrap()));
        input.extend_from_slice(&wasm);
        push_host(&mut input, &HostFrame::Update { env: env(2), event: 1, current: 0 });
        let (code, output) = run_bytes(&input);
        assert_eq!(code, 1);
        let out_frames = frames(&output);
        assert!(matches!(
            out_frames.last(),
            Some(WorkerFrame::Error { code: ErrorCode::BadProtocol, .. })
        ));
    }

    #[test]
    fn rejects_init_failure_invalid_result_and_truncated_input() {
        let bad_init = wat::parse_str(
            r#"(module
                (func (export "kibo_init") (result i32) i32.const -1)
                (func (export "kibo_update") (param i32 i32) (result i32) local.get 1))"#,
        )
        .unwrap();
        let mut input = Vec::new();
        push_host(&mut input, &HostFrame::Hello(env(1)));
        let load = LoadHeader::new(env(2), vec![1], &bad_init).unwrap();
        push_host(&mut input, &HostFrame::Load(load));
        input.extend_from_slice(&bad_init);
        let (code, output) = run_bytes(&input);
        assert_eq!(code, 1);
        assert!(matches!(
            frames(&output).last(),
            Some(WorkerFrame::Error { code: ErrorCode::BadValue, .. })
        ));

        // Truncated input exits non-zero and emits nothing beyond acknowledged frames.
        let wasm = guest_wasm();
        let input = session_input(&wasm);
        let truncated = &input[..input.len() - 3];
        let (code, _) = run_bytes(truncated);
        assert_eq!(code, 1);

        // Empty input means host closed stdin before Hello: clean stop.
        assert_eq!(run_bytes(b""), (0, vec![]));

        // A digest helper is unaffected by unrelated bytes.
        assert_ne!(digest(b"a", &wasm), digest(b"b", &wasm));
    }
}
