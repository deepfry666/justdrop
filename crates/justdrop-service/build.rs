fn main() {
    println!("cargo:rerun-if-changed=justdrop-restore-wifi.manifest");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let manifest_path =
            std::path::Path::new(&manifest_dir).join("justdrop-restore-wifi.manifest");
        println!("cargo:rustc-link-arg-bin=justdrop-restore-wifi=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=justdrop-restore-wifi=/MANIFESTUAC:NO");
        println!(
            "cargo:rustc-link-arg-bin=justdrop-restore-wifi=/MANIFESTINPUT:{}",
            manifest_path.display()
        );
    }
}
