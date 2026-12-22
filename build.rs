//! Puts the name, version and description that Windows shows for a program in `iris.exe`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut details = winresource::WindowsResource::new();
    details
        .set("CompanyName", "Iris")
        .set("ProductName", "Iris")
        .set("FileDescription", "Iris - local network proxy")
        .set("InternalName", "iris")
        .set("OriginalFilename", "iris.exe")
        .set("LegalCopyright", "Copyright (c) 2026 Iris");
    // For the program alone: the library does not carry them into others.
    let result = details.compile_for("iris");
    result.expect("the Windows resource compiler (rc.exe, or windres of MinGW)");
}
