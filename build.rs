fn main() {
    println!("cargo:rerun-if-changed=src/prefault.c");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" && std::env::var("CARGO_FEATURE_SECRETMEM").is_ok() {
        let out_dir = std::env::var("OUT_DIR").unwrap();
        let obj_path = format!("{}/prefault.o", out_dir);
        let lib_path = format!("{}/libprefault.a", out_dir);

        let cc = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
        let status = std::process::Command::new(&cc)
            .arg("-O3")
            .arg("-c")
            .arg("src/prefault.c")
            .arg("-o")
            .arg(&obj_path)
            .status()
            .expect("failed to execute C compiler");
        assert!(
            status.success(),
            "C compiler failed to compile src/prefault.c"
        );

        let ar = std::env::var("AR").unwrap_or_else(|_| "ar".to_string());
        let ar_status = std::process::Command::new(&ar)
            .arg("crus")
            .arg(&lib_path)
            .arg(&obj_path)
            .status()
            .expect("failed to execute ar");
        assert!(ar_status.success(), "ar failed to create static library");

        println!("cargo:rustc-link-search=native={}", out_dir);
        println!("cargo:rustc-link-lib=static=prefault");
    }
}
