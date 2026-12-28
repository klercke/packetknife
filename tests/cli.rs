//! Integration tests for the top-level CLI.

use std::process::Command;

#[test]
fn version_uses_binary_name() {
    let output = Command::new(env!("CARGO_BIN_EXE_pkt"))
        .arg("--version")
        .output()
        .expect("failed to run pkt");

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        concat!("pkt ", env!("CARGO_PKG_VERSION"), "\n")
    );
}
