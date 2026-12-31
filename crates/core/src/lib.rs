//! The core library for packetknife.

mod address;
mod block;
mod output;
mod subnet;

pub use address::{Ipv6Input, Ipv6ParseError};
pub use block::{GlobalReachability, Ipv6Block, Scope};
pub use output::Ipv6Output;
pub use subnet::{Ipv6Field, Ipv6FieldKind, Ipv6Subnet};
