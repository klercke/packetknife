//! The main CLI interface for packetknife.

use std::process::ExitCode;

use anstyle::{AnsiColor, Style};
use clap::{Parser, Subcommand};
use packetknife_core::{Ipv6Input, Ipv6Output, Ipv6ParseError};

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
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Ip { address } => ip(&address),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            anstream::eprintln!("{ERROR}error:{ERROR:#} {e}");
            ExitCode::FAILURE
        }
    }
}

/// Decodes `address` and prints what is known about it.
fn ip(address: &str) -> Result<(), Ipv6ParseError> {
    let input: Ipv6Input = address.parse()?;
    let output = Ipv6Output::from(&input);

    if output.unexpected_zone() {
        anstream::eprintln!(
            "{WARNING}warning:{WARNING:#} zones should not be used on global or loopback addresses"
        );
    }

    anstream::println!("{}", render::Pretty(&output));

    Ok(())
}
