//! A deliberately narrow, reproducible ZIP profile for the local experiment.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Cursor, Read, Write},
    path::Path,
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const MANIFEST: usize = 16 * 1024;
const MODULE: usize = 1024 * 1024;
const PACKAGE: usize = MODULE + MANIFEST + 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    format: u32,
    api: String,
    pub id: String,
    pub version: String,
    pub name: String,
    permissions: Vec<String>,
    pub tab: Tab,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tab {
    pub id: String,
    pub title: String,
    pub label: String,
    pub actions: Vec<Action>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub event: u8,
    pub label: String,
}

fn slug(s: &str) -> bool {
    (1..=40).contains(&s.len())
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn label(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 48 && !s.chars().any(char::is_control)
}

impl Manifest {
    fn parse(raw: &[u8]) -> Result<Self> {
        let m: Self = serde_json::from_slice(raw)?;
        ensure!(
            m.format == 1 && m.api == "kibo:lab/number-panel@0.1.0",
            "unsupported format or API"
        );
        ensure!(m.permissions.is_empty(), "this lab accepts no permissions");
        ensure!(
            m.id.starts_with("local.")
                && m.id.split('.').count() == 2
                && m.id.split('.').all(slug)
                && slug(&m.tab.id),
            "invalid lab ID"
        );
        ensure!(
            m.version.split('.').count() == 3
                && m.version
                    .split('.')
                    .all(|v| v.parse::<u32>().is_ok_and(|n| n.to_string() == v)),
            "use major.minor.patch"
        );
        ensure!(
            [&m.name, &m.tab.title, &m.tab.label]
                .into_iter()
                .all(|s| label(s)),
            "invalid label"
        );
        ensure!(
            (1..=4).contains(&m.tab.actions.len()),
            "expected 1 to 4 actions"
        );
        let mut events = BTreeSet::new();
        for a in &m.tab.actions {
            ensure!(
                label(&a.label) && a.event > 0 && events.insert(a.event),
                "invalid or repeated action"
            );
        }
        Ok(m)
    }
}

pub struct Package {
    pub manifest: Manifest,
    pub digest: String,
    pub guest: crate::guest::Guest,
}

fn read(reader: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, "size limit exceeded");
    Ok(bytes)
}

fn archive(manifest: &[u8], wasm: &[u8]) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Stored)
        .last_modified_time(zip::DateTime::default());
    for (name, data) in [("manifest.json", manifest), ("module.wasm", wasm)] {
        zip.start_file(name, options)?;
        zip.write_all(data)?;
    }
    Ok(zip.finish()?.into_inner())
}

impl Package {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut zip = ZipArchive::new(Cursor::new(bytes))?;
        ensure!(zip.len() == 2, "expected exactly two files");
        let mut entry = |idx, name: &str, limit| -> Result<Vec<u8>> {
            let file = zip.by_index(idx)?;
            ensure!(
                file.name_raw() == name.as_bytes()
                    && file.is_file()
                    && file.compression() == CompressionMethod::Stored
                    && !file.encrypted(),
                "expected a stored file named {name}"
            );
            read(file, limit)
        };
        let json = entry(0, "manifest.json", MANIFEST)?;
        let wasm = entry(1, "module.wasm", MODULE)?;
        // Reject hidden entries, ambiguous headers and extra bytes. Only our packer is supported.
        ensure!(
            archive(&json, &wasm)? == bytes,
            "not a canonical lab package"
        );
        Ok(Self {
            manifest: Manifest::parse(&json)?,
            digest: hex::encode(Sha256::digest(bytes)),
            guest: crate::guest::Guest::validate(&wasm)?,
        })
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::parse(&read(File::open(path).context("open package")?, PACKAGE)?)
    }

    pub fn pack(manifest: &Path, module: &Path, out: &Path) -> Result<Self> {
        let json = read(File::open(manifest).context("open manifest")?, MANIFEST)?;
        let wasm = read(File::open(module).context("build the guest first")?, MODULE)?;
        let bytes = archive(&json, &wasm)?;
        let package = Self::parse(&bytes)?;
        File::create_new(out)
            .context("choose a new output filename")?
            .write_all(&bytes)?;
        Ok(package)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EXAMPLE: &str = include_str!("../counter/manifest.json");

    #[test]
    fn reject_incompatible_metadata_before_loading() {
        for bad in [
            EXAMPLE.replace("0.1.0", "2.0.0"),
            EXAMPLE.replace("[]", r#"["storage"]"#),
            EXAMPLE.replace("local.counter", "../counter"),
            EXAMPLE.replace("event\": 2", "event\": 1"),
        ] {
            assert!(Manifest::parse(bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn inspect_does_not_execute_and_trailing_data_is_rejected() {
        let wasm = wat::parse_str(
            r#"(module
            (func (export "kibo_init") (result i32) unreachable)
            (func (export "kibo_update") (param i32 i32) (result i32) i32.const 0))"#,
        )
        .unwrap();
        let mut raw = archive(EXAMPLE.as_bytes(), &wasm).unwrap();
        let p = Package::parse(&raw).unwrap();
        assert!(p.guest.call(None, 0).is_err());
        raw.push(0);
        assert!(Package::parse(&raw).is_err());
    }
}
