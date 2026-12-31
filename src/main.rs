//! The main CLI interface for packetknife.

use std::{error::Error, process::ExitCode};

use anstyle::{AnsiColor, Style};
use clap::{Parser, Subcommand};
use packetknife_core::{Ipv6Input, Ipv6Output, Ipv6ParseError, parse_prefix_len};

mod render;

/// The style used for the `error:` label.
const ERROR: Style = AnsiColor::Red.on_default().bold();
/// The style used for the `warning:` label.
const WARNING: Style = AnsiColor::Yellow.on_default().bold();

#[derive(Parser)]
#[command(name = "pkt", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Decode an IP address.
    Ip {
        /// The address to decode, as `<addr>[%zone][/len]`.
        address: String,

        /// The length of the prefix that is shared by the whole site, to show the subnet ID.
        #[arg(long, value_name = "LEN", value_parser = parse_site_prefix)]
        site_prefix: Option<u8>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Ip {
            address,
            site_prefix,
        } => ip(&address, site_prefix),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            anstream::eprintln!("{ERROR}error:{ERROR:#} {e}");
            ExitCode::FAILURE
        }
    }
}

/// Parses a site prefix length, with or without its `/`.
fn parse_site_prefix(s: &str) -> Result<u8, Ipv6ParseError> {
    parse_prefix_len(s.strip_prefix('/').unwrap_or(s))
}

/// Decodes `address` and prints what is known about it.
fn ip(address: &str, site_prefix: Option<u8>) -> Result<(), Box<dyn Error>> {
    let mut input: Ipv6Input = address.parse()?;
    if let Some(site_prefix) = site_prefix {
        input = input.with_site_prefix(site_prefix)?;
    }
    let output = Ipv6Output::from(&input);

    if output.unexpected_zone() {
        anstream::eprintln!(
            "{WARNING}warning:{WARNING:#} zones should not be used on global or loopback addresses"
        );
    }

    anstream::println!("{}", render::Pretty(&output));

    Ok(())
}
