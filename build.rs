fn main() {
    println!("cargo:rerun-if-changed=assets/kibo.ico");
    println!("cargo:rerun-if-changed=ROADMAP.md");
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let roadmap = match std::fs::read_to_string("ROADMAP.md") {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => panic!("Unable to load the project roadmap: {error}"),
    };
    std::fs::write(output.join("roadmap.md"), roadmap).expect("Could not embed the roadmap");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        winresource::WindowsResource::new()
            .set_icon("assets/kibo.ico")
            .set("ProductName", "Kibo")
            .set("FileDescription", "Kibo - Rust Desktop")
            .compile()
            .expect("Unable to compile Windows resources");
    }
}
