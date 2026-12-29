fn main() {
    tauri_build::build();
    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    println!("cargo:rerun-if-changed=../native");
    let mut b = cc::Build::new();
    if target == "macos" {
        b.file("../native/mac.m").flag("-fobjc-arc");
        for framework in ["Cocoa", "Carbon", "ApplicationServices"] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    } else if target == "windows" {
        b.file("../native/windows.c").flag_if_supported("/std:c11");
        println!("cargo:rustc-link-lib=user32");
        println!("cargo:rustc-link-lib=shell32");
        println!("cargo:rustc-link-lib=shcore");
    } else {
        panic!("Nodavo supports Windows and macOS")
    }
    b.compile("nodavo_bridge");
}
