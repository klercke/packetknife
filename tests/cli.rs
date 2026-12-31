//! Integration tests for the top-level CLI.

use std::process::{Command, Output};

/// Runs `pkt` with `args` and returns its output.
fn pkt(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pkt"))
        .args(args)
        .env_remove("CLICOLOR_FORCE")
        .output()
        .expect("failed to run pkt")
}

#[test]
fn version_uses_binary_name() {
    let output = pkt(&["--version"]);

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        concat!("pkt ", env!("CARGO_PKG_VERSION"), "\n")
    );
}

#[test]
fn ip_prints_plain_text_when_piped() {
    let output = pkt(&["ip", "fe80::1"]);

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "           \
           ╭──────────────────────────────╮
  ╭────────┴────────╮                     │
  fe80:0000:0000:0000:0000:0000:0000:0001/64
  ╰────────┬────────╯ ╰────────┬────────╯
     subnet prefix       interface ID

  Link-local  fe80::/10  RFC 4291

  Compressed          fe80::1
  Network             fe80::/64 (assumed)
  Addresses           2^64
  Scope               link-local
  Globally reachable  no
"
    );
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}

#[test]
fn ip_rejects_malformed_address() {
    let output = pkt(&["ip", "fe80::1/129"]);

    assert!(!output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: the given prefix length '129' could not be parsed into an integer from 0-128 (inclusive)\n"
    );
}

#[test]
fn ip_warns_about_unexpected_zone() {
    let output = pkt(&["ip", "2001:db8::1%eth0"]);

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Documentation"));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "warning: zones should not be used on global or loopback addresses\n"
    );
}

#[test]
fn ip_splits_out_the_subnet_id_with_a_site_prefix() {
    for len in ["48", "/48"] {
        let output = pkt(&["ip", "2001:db8:1:2::1", "--site-prefix", len]);

        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("subnet ID"));
    }
}

#[test]
fn ip_rejects_unsuitable_site_prefix() {
    let cases = [
        (
            "2001:db8::1/56",
            "error: the site prefix /60 is longer than the subnet prefix /56\n",
        ),
        (
            "fd00::1",
            "error: a site prefix can only be given for a global unicast address (2000::/3)\n",
        ),
    ];

    for (address, expected) in cases {
        let output = pkt(&["ip", address, "--site-prefix", "60"]);

        assert!(!output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), "");
        assert_eq!(String::from_utf8_lossy(&output.stderr), expected);
    }
}
