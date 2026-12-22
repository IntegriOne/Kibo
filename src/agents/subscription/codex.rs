//! Codex owns OAuth and the local callback. The desktop only presents a login prompt.
use super::{Login, Provider, Result};
use serde_json::{Value, json};
use std::{path::Path, process::Stdio, time::Duration};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use zeroize::Zeroizing;

const DEVICE_URL: &str = "https://auth.openai.com/codex/device";
const FAILED: &str = "Could not start Codex sign-in. Update Codex or try the other sign-in method.";
const INCOMPLETE: &str = "Sign-in did not finish. Try again or use the other method.";
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SignIn {
    Device,
    Browser,
}

impl SignIn {
    fn kind(self) -> &'static str {
        match self {
            Self::Device => "chatgptDeviceCode",
            Self::Browser => "chatgpt",
        }
    }
}

#[derive(Clone)]
pub struct SignInPrompt {
    url: Zeroizing<String>,
    code: Option<Zeroizing<String>>,
}

impl SignInPrompt {
    fn parse(flow: SignIn, data: &Value) -> Result<Self> {
        if data["type"] != flow.kind() {
            return Err(FAILED);
        }
        let (url, code) = match flow {
            SignIn::Device => {
                if data["verificationUrl"] != DEVICE_URL {
                    return Err(FAILED);
                }
                let code = data["userCode"]
                    .as_str()
                    .filter(|v| {
                        (4..=32).contains(&v.len())
                            && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                    })
                    .ok_or(FAILED)?;
                (DEVICE_URL, Some(Zeroizing::new(code.to_owned())))
            }
            SignIn::Browser => {
                let raw = data["authUrl"].as_str().ok_or(FAILED)?;
                let url = url::Url::parse(raw).map_err(|_| FAILED)?;
                if url.scheme() != "https"
                    || !matches!(url.host_str(), Some("auth.openai.com" | "chatgpt.com"))
                    || url.port().is_some()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.as_str() != raw
                    || raw.len() > 16384
                {
                    return Err(FAILED);
                }
                (raw, None)
            }
        };
        Ok(Self {
            url: Zeroizing::new(url.to_owned()),
            code,
        })
    }
    pub fn code(&self) -> Option<&str> {
        self.code.as_ref().map(|s| s.as_str())
    }
    pub fn open(&self) -> std::io::Result<()> {
        open::that_detached(self.url.as_str())
    }
}

async fn send(input: &mut (impl AsyncWrite + Unpin), message: Value) -> Result<()> {
    input
        .write_all(format!("{message}\n").as_bytes())
        .await
        .map_err(|_| FAILED)
}

async fn next(output: &mut (impl AsyncBufRead + Unpin)) -> Result<Value> {
    let mut line = Zeroizing::new(Vec::new());
    output
        .take(256 * 1024)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| FAILED)?;
    if !line.ends_with(b"\n") {
        return Err(INCOMPLETE);
    }
    serde_json::from_slice(&line).map_err(|_| FAILED)
}

async fn response(output: &mut (impl AsyncBufRead + Unpin), id: u32) -> Result<Value> {
    loop {
        let mut message = next(output).await?;
        if message["id"] == id {
            if !message["result"].is_object() {
                return Err(FAILED);
            }
            return Ok(message["result"].take());
        }
    }
}

impl Login {
    pub async fn sign_in(
        path: &Path,
        flow: SignIn,
        prompt: impl FnOnce(SignInPrompt) -> Result<()>,
    ) -> Result<Self> {
        let login = Self::executable(Provider::Codex, path)?;
        let dir = tempfile::tempdir().map_err(|_| FAILED)?;
        let mut child = login
            .command(dir.path())
            .args(["app-server", "--listen", "stdio://"])
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| FAILED)?;
        let mut input = child.stdin.take().ok_or(FAILED)?;
        let mut output = BufReader::new(child.stdout.take().ok_or(FAILED)?);
        let start = async {
            send(
                &mut input,
                json!({"id":1,"method":"initialize","params":{"clientInfo":{
                    "name":"kibo","title":"Kibo","version":env!("CARGO_PKG_VERSION")
                }}}),
            )
            .await?;
            response(&mut output, 1).await?;
            send(&mut input, json!({"method":"initialized","params":{}})).await?;
            send(
                &mut input,
                json!({"id":2,"method":"account/login/start","params":{"type":flow.kind()}}),
            )
            .await?;
            response(&mut output, 2).await
        };
        let data = tokio::time::timeout(Duration::from_secs(45), start)
            .await
            .map_err(|_| FAILED)??;
        let id = data["loginId"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or(FAILED)?
            .to_owned();
        prompt(SignInPrompt::parse(flow, &data)?)?;
        drop(data);
        let wait = async {
            loop {
                let message = next(&mut output).await?;
                if message["method"] == "account/login/completed"
                    && message["params"]["loginId"] == id
                {
                    return if message["params"]["success"] == true {
                        Ok(())
                    } else {
                        Err(INCOMPLETE)
                    };
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(900), wait)
            .await
            .map_err(|_| "Sign-in expired. Start again.")??;
        drop(input);
        // This per-attempt process is also terminated on Stop or project close by kill_on_drop.
        if tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_err()
        {
            let _ = child.kill().await;
        }
        login.check().await?;
        Ok(login)
    }
}

#[test]
fn sign_in_only_opens_provider_pages() {
    for url in [
        "https://auth.openai.com.example.invalid/",
        "https://chatgpt.com@other.invalid/",
        "http://chatgpt.com/",
        "file:///test",
        "https://chatgpt.com:444/",
    ] {
        let data = json!({"authUrl":url,"type":"chatgpt"});
        assert!(SignInPrompt::parse(SignIn::Browser, &data).is_err());
    }
    let mut data = json!({"type":"chatgptDeviceCode","verificationUrl":"https://auth.openai.com/codex/device?x","userCode":"TEST-0000"});
    assert!(SignInPrompt::parse(SignIn::Device, &data).is_err());
    data["verificationUrl"] = json!(DEVICE_URL);
    data["userCode"] = json!("invalid\nmessage");
    assert!(SignInPrompt::parse(SignIn::Device, &data).is_err());
}
