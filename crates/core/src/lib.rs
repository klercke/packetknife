//! The core library for packetknife.

mod address;
mod block;

pub use address::{Ipv6Input, Ipv6ParseError};
pub use block::{GlobalReachability, Ipv6Block, Scope};
