mod guest;
mod package;
#[cfg(feature = "ui")]
mod ui;

use anyhow::{Result, bail};
use package::Package;
use std::path::PathBuf;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let cmd = args.next().unwrap_or_default();
    let paths: Vec<_> = args.map(PathBuf::from).collect();
    let pkg = match (cmd.to_str(), paths.as_slice()) {
        (Some("pack"), [manifest, wasm, out]) => Package::pack(manifest, wasm, out)?,
        (Some("inspect" | "run" | "preview"), [path]) => Package::open(path)?,
        _ => bail!("use pack MANIFEST WASM OUT | inspect PACKAGE | run PACKAGE | preview PACKAGE"),
    };
    let m = &pkg.manifest;
    println!(
        "{} v{} ({})  SHA-256 {}",
        m.name, m.version, m.id, pkg.digest
    );
    println!(
        "Tab {} / {}  [{}]  permissions: none",
        m.id, m.tab.id, m.tab.title
    );
    if cmd == "run" {
        let mut value = pkg.guest.call(None, 0)?;
        println!("{} = {value}", m.tab.label);
        for a in &m.tab.actions {
            value = pkg.guest.call(Some(a.event), value)?;
            println!("{} -> {value}", a.label);
        }
    } else if cmd == "preview" {
        #[cfg(feature = "ui")]
        return ui::show(pkg);
        #[cfg(not(feature = "ui"))]
        bail!("enable the ui feature to open the desktop preview");
    }
    Ok(())
}
