//! The main CLI interface for packetknife.

use clap::Parser;

#[derive(Parser)]
#[command(name = "pkt", version, about)]
struct Cli {}

fn main() {
    let Cli {} = Cli::parse();
}
