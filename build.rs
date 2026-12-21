use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=client/src");
    println!("cargo:rerun-if-changed=src/query/input.rs");
    println!("cargo:rerun-if-changed=client/Cargo.toml");
    println!("cargo:rerun-if-changed=client/Cargo.lock");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // Keep nested Cargo builds off the server's target directory lock.
    let target = PathBuf::from("client/target");
    let result = Command::new(env::var_os("CARGO").unwrap())
        .args([
            "build",
            "--manifest-path",
            "client/Cargo.toml",
            "--locked",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "--target-dir",
        ])
        .arg(&target)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .status()
        .expect("No se pudo ejecutar Cargo para el navegador");
    assert!(
        result.success(),
        "Revisa la compilación del cliente y rustup target add wasm32-unknown-unknown"
    );
    wasm_bindgen_cli_support::Bindgen::new()
        .input_path(target.join("wasm32-unknown-unknown/release/loganalysis_client.wasm"))
        .out_name("client")
        .web(true)
        .unwrap()
        .generate(out)
        .expect("No se pudo enlazar el cliente WebAssembly");
}
