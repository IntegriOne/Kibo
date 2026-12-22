//! Legacy OTR1 record storage from core.ProjectStore.
//! The payload of each index or snapshot is opaque to this layer.

use flate2::{Compression, Crc, Decompress, FlushDecompress, Status, write::ZlibEncoder};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

pub const BODY: u8 = 1;
pub const ENTRY: u8 = 2;
pub const SNAPSHOT: u8 = 3;
pub const TOMBSTONE: u8 = 4;
pub const WS: u8 = 5;
pub(super) const BODY_Z: u8 = 6;
pub(super) const SNAPSHOT_Z: u8 = 7;
const HEADER: &[u8; 8] = b"OTR1\0\0\0\x01";
const FRAME: u64 = 8;
const MAX_RECORD: usize = 512 * 1024 * 1024;

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn deflate(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data)?;
    encoder.finish()
}

fn inflate(data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut decoder = Decompress::new(true);
    let mut buf = [0; 8192];
    loop {
        let before = decoder.total_out();
        let offset = decoder.total_in() as usize;
        let status = decoder
            .decompress(&data[offset..], &mut buf, FlushDecompress::None)
            .map_err(|_| invalid("corrupt compressed record"))?;
        let count = (decoder.total_out() - before) as usize;
        if output.len() + count > limit {
            return Err(invalid("compressed record exceeds its limit"));
        }
        output.extend_from_slice(&buf[..count]);
        if status == Status::StreamEnd {
            return Ok(output);
        }
        if count == 0 && decoder.total_in() as usize == offset {
            return Err(invalid("incomplete compressed record"));
        }
    }
}

fn checksum(kind: u8, data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(&[kind]);
    crc.update(data);
    crc.sum()
}

/// Strict, read-only OTR1 scan for imports. Never repair the user's source.
pub(super) fn visit_records<'a>(
    data: &'a [u8],
    mut visit: impl FnMut(u8, usize, &'a [u8]) -> super::Result<()>,
) -> super::Result<()> {
    let mut rest = data
        .strip_prefix(HEADER)
        .ok_or("Unsupported legacy archive version")?;
    while !rest.is_empty() {
        let offset = data.len() - rest.len();
        let header = rest.get(..9).ok_or("Incomplete OTR1 record header")?;
        let frame = Frame::decode(header);
        if !frame.valid_length() || frame.size() > rest.len() as u64 {
            return Err(format!("Invalid OTR1 record length at {offset}").into());
        }
        let (record, tail) = rest.split_at(frame.size() as usize);
        if checksum(frame.kind, &record[9..]) != frame.crc {
            return Err(format!("Invalid OTR1 checksum at {offset}").into());
        }
        visit(frame.kind, offset, &record[9..])?;
        rest = tail;
    }
    Ok(())
}

pub(super) fn capture_body(kind: u8, data: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    match kind {
        BODY if data.len() <= limit => Ok(data.to_vec()),
        BODY_Z => inflate(data, limit),
        _ => Err(invalid("Invalid or oversized OTR1 body")),
    }
}

#[derive(Clone, Copy)]
struct Frame {
    len: u32,
    crc: u32,
    kind: u8,
}
impl Frame {
    fn decode(buf: &[u8]) -> Self {
        Self {
            len: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            crc: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            kind: buf[8],
        }
    }
    fn size(self) -> u64 {
        FRAME + u64::from(self.len)
    }
    fn valid_length(self) -> bool {
        (1..=MAX_RECORD).contains(&(self.len as usize))
    }
    fn plain(self) -> u8 {
        match self.kind {
            BODY_Z => BODY,
            SNAPSHOT_Z => SNAPSHOT,
            other => other,
        }
    }
}

/// Keep offsets ordered by access time without scanning the cache on a hit.
#[derive(Default)]
struct Cache {
    bodies: HashMap<u64, (u64, Arc<[u8]>)>,
    order: BTreeMap<u64, u64>,
    clock: u64,
    bytes: usize,
    limit: usize,
}

impl Cache {
    fn get(&mut self, offset: u64) -> Option<Arc<[u8]>> {
        let (stamp, bytes) = self.bodies.get_mut(&offset)?;
        self.order.remove(stamp);
        self.clock += 1;
        *stamp = self.clock;
        self.order.insert(*stamp, offset);
        Some(Arc::clone(bytes))
    }
    fn put(&mut self, offset: u64, bytes: Arc<[u8]>) {
        if bytes.is_empty() || bytes.len() > self.limit {
            return;
        }
        self.clock += 1;
        self.bytes += bytes.len();
        if let Some((old, data)) = self.bodies.insert(offset, (self.clock, bytes)) {
            self.order.remove(&old);
            self.bytes -= data.len();
        }
        self.order.insert(self.clock, offset);
        while self.bytes > self.limit {
            let Some((_, off)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, data)) = self.bodies.remove(&off) {
                self.bytes -= data.len();
            }
        }
    }
}

#[derive(Default)]
struct Snapshots {
    total: u64,
    last: u64,
    hash: Option<[u8; 32]>,
}
impl Snapshots {
    fn record(&mut self, size: u64, data: &[u8]) {
        self.total += size;
        self.last = size;
        self.hash = Some(Sha256::digest(data).into());
    }
}

pub struct ProjectStore {
    path: PathBuf,
    file: File,
    end: u64,
    dirty: bool,
    read_only: bool,
    cache: Cache,
    snapshots: Snapshots,
    unpack_limit: usize,
}

/// Metadata summary of a valid OTR1 record recovered during inspection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveredRecord {
    pub kind: u8,
    pub offset: u64,
    pub payload_len: usize,
}

/// Summary of intact records and unrecoverable/damaged segments in a project store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub records: Vec<RecoveredRecord>,
    pub damaged_offsets: Vec<u64>,
    pub truncated_tail_offset: Option<u64>,
    pub read_only: bool,
    pub file_size: u64,
}

impl RecoveryReport {
    /// Human-readable warnings for damaged or truncated segments without discarding intact records.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        for &offset in &self.damaged_offsets {
            if self.truncated_tail_offset == Some(offset) {
                out.push(format!(
                    "Truncated tail record at byte offset {offset} could not be recovered."
                ));
            } else {
                out.push(format!(
                    "Damaged record at byte offset {offset} was skipped."
                ));
            }
        }
        out
    }

    /// Single-line recovery banner suitable for UI status/dialogs when partial damage occurred.
    pub fn warning_summary(&self) -> Option<String> {
        if self.damaged_offsets.is_empty() {
            return None;
        }
        let offsets: Vec<String> = self.damaged_offsets.iter().map(u64::to_string).collect();
        let detail = if let Some(tail) = self.truncated_tail_offset {
            format!("truncated tail at offset {tail}")
        } else {
            format!("skipped damaged offset(s) [{}]", offsets.join(", "))
        };
        Some(format!(
            "Recovered {} record(s) with warnings: {}.",
            self.records.len(),
            detail
        ))
    }
}

impl ProjectStore {
    pub fn open(path: &Path, cache_bytes: usize) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        let mut end = file.metadata()?.len();
        if end == 0 {
            file.write_all(HEADER)?;
            file.sync_all()?;
            end = HEADER.len() as u64;
        } else {
            let mut buf = [0; 8];
            file.read_exact(&mut buf)?;
            if buf[..4] != HEADER[..4] {
                return Err(invalid("not a Kibo project file"));
            }
        }
        Ok(Self {
            path: path.into(),
            file,
            end,
            dirty: false,
            read_only: false,
            cache: Cache {
                limit: cache_bytes,
                ..Default::default()
            },
            snapshots: Snapshots::default(),
            unpack_limit: MAX_RECORD,
        })
    }

    /// Opens an existing OTR1 store strictly read-only so inspection/recovery never alters the source file.
    pub fn open_read_only(path: &Path, cache_bytes: usize) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(false).open(path)?;
        let end = file.metadata()?.len();
        let mut buf = [0; 8];
        file.read_exact(&mut buf)?;
        if buf[..4] != HEADER[..4] {
            return Err(invalid("not a Kibo project file"));
        }
        Ok(Self {
            path: path.into(),
            file,
            end,
            dirty: false,
            read_only: true,
            cache: Cache {
                limit: cache_bytes,
                ..Default::default()
            },
            snapshots: Snapshots::default(),
            unpack_limit: MAX_RECORD,
        })
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }
    pub fn set_unpack_limit(&mut self, limit: usize) {
        self.unpack_limit = limit.min(MAX_RECORD);
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn size(&self) -> u64 {
        self.end
    }
    pub fn has_records(&self) -> bool {
        self.end > HEADER.len() as u64
    }
    pub fn dead_snapshot_bytes(&self) -> u64 {
        self.snapshots.total - self.snapshots.last
    }
    pub fn looks_like_store(path: &Path) -> bool {
        let mut magic = [0; 4];
        File::open(path)
            .and_then(|mut f| f.read_exact(&mut magic))
            .is_ok()
            && magic == *b"OTR1"
    }

    pub fn append_snapshot(&mut self, data: &[u8]) -> io::Result<bool> {
        let hash: [u8; 32] = Sha256::digest(data).into();
        if self.snapshots.hash == Some(hash) {
            return Ok(false);
        }
        self.append(SNAPSHOT, data)?;
        Ok(true)
    }

    pub fn append(&mut self, kind: u8, data: &[u8]) -> io::Result<u64> {
        if self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "project store is opened read-only",
            ));
        }
        if data.len() >= MAX_RECORD || !(BODY..=WS).contains(&kind) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid record type or size",
            ));
        }
        let packed =
            if matches!(kind, BODY | SNAPSHOT) && (256..=self.unpack_limit).contains(&data.len()) {
                let z = deflate(data)?;
                (z.len() < data.len() * 9 / 10).then_some(z)
            } else {
                None
            };
        let tag = match (kind, packed.is_some()) {
            (BODY, true) => BODY_Z,
            (SNAPSHOT, true) => SNAPSHOT_Z,
            _ => kind,
        };
        let payload = packed.as_deref().unwrap_or(data);
        let len = (payload.len() + 1) as u32;
        let pos = self.end;
        self.file.seek(SeekFrom::Start(pos))?;
        self.file.write_all(&len.to_be_bytes())?;
        self.file.write_all(&checksum(tag, payload).to_be_bytes())?;
        self.file.write_all(&[tag])?;
        self.file.write_all(payload)?;
        let size = FRAME + u64::from(len);
        self.end += size;
        self.dirty = true;
        if kind == SNAPSHOT {
            self.snapshots.record(size, data);
        }
        if kind == BODY && data.len() <= self.cache.limit {
            self.cache.put(pos, Arc::from(data));
        }
        Ok(pos)
    }

    fn frame(&mut self, pos: u64) -> io::Result<Frame> {
        let mut buf = [0; 9];
        self.file.seek(SeekFrom::Start(pos))?;
        self.file.read_exact(&mut buf)?;
        Ok(Frame::decode(&buf))
    }

    fn read_data(&mut self, pos: u64, frame: Frame) -> io::Result<Vec<u8>> {
        if !frame.valid_length() || frame.size() > self.file.metadata()?.len().saturating_sub(pos) {
            return Err(invalid("invalid record length"));
        }
        self.file.seek(SeekFrom::Start(pos + FRAME + 1))?;
        let mut data = vec![0; frame.len as usize - 1];
        self.file.read_exact(&mut data)?;
        if checksum(frame.kind, &data) != frame.crc {
            return Err(invalid("bad record checksum"));
        }
        if frame.plain() != frame.kind {
            inflate(&data, self.unpack_limit)
        } else {
            Ok(data)
        }
    }

    pub fn read_body(&mut self, pos: u64) -> io::Result<Arc<[u8]>> {
        if let Some(data) = self.cache.get(pos) {
            return Ok(data);
        }
        let frame = self.frame(pos)?;
        if frame.plain() != BODY {
            return Err(invalid("expected a body record"));
        }
        let data: Arc<[u8]> = self.read_data(pos, frame)?.into();
        self.cache.put(pos, Arc::clone(&data));
        Ok(data)
    }

    // Verify candidates in chunks so a damaged length cannot force a large allocation.
    fn valid_at(&mut self, pos: u64, size: u64) -> io::Result<bool> {
        if size.saturating_sub(pos) < FRAME + 1 {
            return Ok(false);
        }
        let frame = self.frame(pos)?;
        if !(BODY..=SNAPSHOT_Z).contains(&frame.kind)
            || !frame.valid_length()
            || frame.size() > size - pos
        {
            return Ok(false);
        }
        let mut crc = Crc::new();
        crc.update(&[frame.kind]);
        let mut left = frame.len as usize - 1;
        let mut buf = [0; 8192];
        while left != 0 {
            let n = left.min(buf.len());
            self.file.read_exact(&mut buf[..n])?;
            crc.update(&buf[..n]);
            left -= n;
        }
        Ok(crc.sum() == frame.crc)
    }

    fn find_valid(&mut self, mut start: u64, size: u64) -> io::Result<Option<u64>> {
        let mut buf = vec![0; 1 << 20];
        while size.saturating_sub(start) >= FRAME + 1 {
            let len = (size - start).min(buf.len() as u64) as usize;
            self.file.seek(SeekFrom::Start(start))?;
            self.file.read_exact(&mut buf[..len])?;
            for (i, header) in buf[..len].windows(9).enumerate() {
                if !(BODY..=SNAPSHOT_Z).contains(&header[8]) {
                    continue;
                }
                let frame = Frame::decode(header);
                let pos = start + i as u64;
                if frame.valid_length() && frame.size() <= size - pos && self.valid_at(pos, size)? {
                    return Ok(Some(pos));
                }
            }
            start += (len - 8) as u64;
        }
        Ok(None)
    }

    /// Body data stays on disk. Return the offsets of damaged records skipped.
    /// Repair is explicit. A read-only scan never moves the append point into the file.
    pub fn scan(
        &mut self,
        repair: bool,
        visit: impl FnMut(u8, u64, Option<&[u8]>),
    ) -> io::Result<Vec<u64>> {
        self.scan_with_report(repair, visit)
            .map(|report| report.damaged_offsets)
    }

    /// Scans all intact records while recording damaged offsets and truncated tails into [`RecoveryReport`].
    pub fn scan_with_report(
        &mut self,
        repair: bool,
        mut visit: impl FnMut(u8, u64, Option<&[u8]>),
    ) -> io::Result<RecoveryReport> {
        if repair && self.read_only {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot repair a read-only project store",
            ));
        }
        let size = self.file.metadata()?.len();
        let mut pos = HEADER.len() as u64;
        let mut stats = Snapshots::default();
        let mut damaged = Vec::new();
        let mut records = Vec::new();
        let mut truncated_tail_offset = None;
        while size.saturating_sub(pos) >= FRAME + 1 {
            let frame = self.frame(pos)?;
            let fits = frame.valid_length() && frame.size() <= size - pos;
            if fits {
                let kind = frame.plain();
                if kind == BODY {
                    records.push(RecoveredRecord {
                        kind: BODY,
                        offset: pos,
                        payload_len: frame.len as usize - 1,
                    });
                    visit(BODY, pos, None);
                    pos += frame.size();
                    continue;
                }
                match self.read_data(pos, frame) {
                    Ok(data) => {
                        if kind == SNAPSHOT {
                            stats.record(frame.size(), &data);
                        }
                        records.push(RecoveredRecord {
                            kind,
                            offset: pos,
                            payload_len: data.len(),
                        });
                        visit(kind, pos, Some(&data));
                        pos += frame.size();
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {}
                    Err(e) => return Err(e),
                }
            } else if frame.valid_length() {
                // A partial final frame may contain arbitrary body bytes. Never
                // interpret data inside such a frame as another index record.
                truncated_tail_offset = Some(pos);
                break;
            }
            damaged.push(pos);
            if fits {
                let after = pos + frame.size();
                if after == size || self.valid_at(after, size)? {
                    pos = after;
                    continue;
                }
            }
            let Some(next) = self.find_valid(pos + 1, size)? else {
                truncated_tail_offset.get_or_insert(pos);
                break;
            };
            pos = next;
        }
        if pos < size {
            if damaged.last() != Some(&pos) {
                damaged.push(pos);
                truncated_tail_offset.get_or_insert(pos);
            }
            if repair {
                self.file.set_len(pos)?;
                self.dirty = true;
            }
        }
        self.cache = Cache {
            limit: self.cache.limit,
            ..Default::default()
        };
        self.snapshots = stats;
        self.end = if repair { pos } else { size };
        Ok(RecoveryReport {
            records,
            damaged_offsets: damaged,
            truncated_tail_offset,
            read_only: self.read_only,
            file_size: if repair { pos } else { size },
        })
    }

    pub fn sync(&mut self) -> io::Result<()> {
        if self.dirty {
            self.file.sync_data()?;
            self.dirty = false;
        }
        Ok(())
    }
    pub fn close(mut self) -> io::Result<()> {
        self.file.sync_all()?;
        self.dirty = false;
        Ok(())
    }
}

impl Drop for ProjectStore {
    fn drop(&mut self) {
        let _ = self.sync();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect()
    }

    #[test]
    fn example_read_only_recovery_keeps_two_valid_records_warns_on_torn_tail_and_preserves_source()
    {
        let dir = tempdir().unwrap();
        let copy = dir.path().join("project-copy.otr1");

        // Arrange: create a sample project copy with two intact records plus a torn third tail.
        let mut store = ProjectStore::open(&copy, 1024 * 1024).unwrap();
        store.append(ENTRY, b"record-one").unwrap();
        store.append(ENTRY, b"record-two").unwrap();
        store.append(BODY, &pattern(400)).unwrap();
        store.close().unwrap();

        let bytes = fs::read(&copy).unwrap();
        let truncated = &bytes[..bytes.len() - 12];
        fs::write(&copy, truncated).unwrap();
        let digest_before: [u8; 32] = Sha256::digest(fs::read(&copy).unwrap()).into();

        // Act: open read-only without mutating the source file.
        let mut ro = ProjectStore::open_read_only(&copy, 1024 * 1024).unwrap();
        assert!(ro.is_read_only());
        assert_eq!(
            ro.append(ENTRY, b"nope").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(
            ro.scan_with_report(true, |_, _, _| {}).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let mut recovered = Vec::new();
        let report = ro
            .scan_with_report(false, |kind, _off, data| {
                if kind == ENTRY
                    && let Some(payload) = data
                {
                    recovered.push(String::from_utf8_lossy(payload).into_owned());
                }
            })
            .unwrap();

        // Assert: two valid records are recovered with warnings, and the source file is untouched.
        assert_eq!(recovered, ["record-one", "record-two"]);
        assert_eq!(report.records.len(), 2);
        assert_eq!(report.damaged_offsets.len(), 1);
        assert!(report.truncated_tail_offset.is_some());
        assert!(report.warning_summary().is_some());
        assert!(!report.warnings().is_empty());
        drop(ro);

        let digest_after: [u8; 32] = Sha256::digest(fs::read(&copy).unwrap()).into();
        assert_eq!(digest_before, digest_after);
        assert!(
            fs::read_dir(dir.path()).unwrap().all(|e| !e
                .unwrap()
                .path()
                .to_string_lossy()
                .ends_with(".sqlite3"))
        );
    }

    #[test]
    fn compression_deflates_large_records_and_deduplicates_identical_snapshots() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("compressed.otr1");

        let page = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{}",
            "<p>the same paragraph again</p>\n".repeat(2000)
        )
        .into_bytes();
        let small = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let snap = format!("settings {}", "issue text ".repeat(5000)).into_bytes();

        let mut s = ProjectStore::open(&file, 0).unwrap();
        let off_page = s.append(BODY, &page).unwrap();
        let off_small = s.append(BODY, &small).unwrap();
        assert!(s.size() < (page.len() / 5) as u64);

        assert!(s.append_snapshot(&snap).unwrap());
        assert!(!s.append_snapshot(&snap).unwrap());
        assert!(s.append_snapshot(b"changed").unwrap());
        assert!(s.dead_snapshot_bytes() > 0);
        s.close().unwrap();

        let mut r = ProjectStore::open_read_only(&file, 0).unwrap();
        let mut last_snap = None;
        let mut body_count = 0;
        let report = r
            .scan_with_report(false, |kind, _, data| {
                if kind == SNAPSHOT
                    && let Some(bytes) = data
                {
                    last_snap = Some(bytes.to_vec());
                } else if kind == BODY {
                    body_count += 1;
                }
            })
            .unwrap();
        assert!(report.damaged_offsets.is_empty());
        assert_eq!(body_count, 2);
        assert_eq!(last_snap.as_deref(), Some(b"changed".as_slice()));
        assert_eq!(r.read_body(off_page).unwrap().as_ref(), page.as_slice());
        assert_eq!(r.read_body(off_small).unwrap().as_ref(), small.as_slice());
    }

    #[test]
    fn mid_file_corruption_preserves_later_records_and_torn_body_blocks_forged_records() {
        let dir = tempdir().unwrap();

        // 1) Bit flip inside an earlier record's payload preserves subsequent records cleanly.
        let mid_file = dir.path().join("mid.otr1");
        let mut s = ProjectStore::open(&mid_file, 1024 * 1024).unwrap();
        let first = s.append(ENTRY, b"entry-1").unwrap();
        s.append(ENTRY, b"entry-2").unwrap();
        s.append(SNAPSHOT, b"snapshot").unwrap();
        s.close().unwrap();

        let mut raw = fs::read(&mid_file).unwrap();
        raw[(first + FRAME + 2) as usize] ^= 0x01;
        fs::write(&mid_file, &raw).unwrap();

        let mut ro = ProjectStore::open_read_only(&mid_file, 1024 * 1024).unwrap();
        let mut seen = Vec::new();
        let report = ro
            .scan_with_report(false, |_, _, data| {
                if let Some(d) = data {
                    seen.push(String::from_utf8_lossy(d).into_owned());
                }
            })
            .unwrap();
        assert_eq!(report.damaged_offsets, vec![first]);
        assert_eq!(seen, ["entry-2", "snapshot"]);
        assert_eq!(fs::read(&mid_file).unwrap(), raw);

        // 2) Torn body holding forged snapshot frame bytes never interprets forged data.
        let torn_file = dir.path().join("torn-body.otr1");
        let mut forged = Vec::new();
        let payload = b"forged by website";
        let f_len = (payload.len() + 1) as u32;
        forged.extend_from_slice(&f_len.to_be_bytes());
        forged.extend_from_slice(&checksum(SNAPSHOT, payload).to_be_bytes());
        forged.push(SNAPSHOT);
        forged.extend_from_slice(payload);

        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_random = |len: usize| -> Vec<u8> {
            (0..len)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (seed >> 33) as u8
                })
                .collect()
        };
        let mut body = next_random(1500);
        body.extend_from_slice(&forged);
        body.extend_from_slice(&next_random(1500));

        let mut tb = ProjectStore::open(&torn_file, 1024 * 1024).unwrap();
        tb.append(ENTRY, b"entry-1").unwrap();
        let body_off = tb.append(BODY, &body).unwrap();
        tb.close().unwrap();

        let tb_bytes = fs::read(&torn_file).unwrap();
        let cut = body_off as usize + FRAME as usize + 1 + 1500 + forged.len() + 64;
        fs::write(&torn_file, &tb_bytes[..cut]).unwrap();

        let mut tb_reopen = ProjectStore::open(&torn_file, 1024 * 1024).unwrap();
        let mut tb_seen = Vec::new();
        let rep = tb_reopen
            .scan_with_report(true, |kind, _, data| {
                if let Some(d) = data {
                    tb_seen.push(format!("{kind}:{}", String::from_utf8_lossy(d)));
                }
            })
            .unwrap();
        assert_eq!(tb_seen, [format!("{ENTRY}:entry-1")]);
        assert_eq!(rep.truncated_tail_offset, Some(body_off));
        assert_eq!(fs::metadata(&torn_file).unwrap().len(), body_off);
    }
}
