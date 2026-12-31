//! Processed IPv6 addresses to be handed to an output renderer.

use crate::{Ipv6Block, Ipv6Input, Ipv6Subnet, Scope};

/// Represents an IPv6 address and the computed data about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Output {
    /// The address in its RFC 5952-compliant compressed form.
    compressed: String,
    /// The address in its fully-expanded form.
    expanded: String,
    /// The optional zone for which the address is valid.
    zone: Option<String>,
    /// The length of the prefix portion of the address.
    prefix_len: Option<u8>,
    /// The well-known blocks that contain this address, from least to most specific.
    blocks: Vec<&'static Ipv6Block>,
    /// Whether a zone was given for an address that should not have one.
    unexpected_zone: bool,
    /// The subnet the address belongs to, if it has one.
    subnet: Option<Ipv6Subnet>,
}

impl Ipv6Output {
    /// Returns the address in its RFC 5952-compliant compressed form.
    #[must_use]
    pub fn compressed(&self) -> &str {
        &self.compressed
    }

    /// Returns the address in its fully-expanded form.
    #[must_use]
    pub fn expanded(&self) -> &str {
        &self.expanded
    }

    /// Returns the zone, if any.
    #[must_use]
    pub fn zone(&self) -> Option<&str> {
        self.zone.as_deref()
    }

    /// Returns the prefix length, if any.
    #[must_use]
    pub const fn prefix_len(&self) -> Option<u8> {
        self.prefix_len
    }

    /// Returns the blocks that contain the address, from least to most specific.
    /// An unassigned address has none.
    #[must_use]
    pub fn blocks(&self) -> &[&'static Ipv6Block] {
        &self.blocks
    }

    /// Returns the most specific block that contains the address.
    /// An unassigned address has none.
    #[must_use]
    pub fn primary(&self) -> Option<&'static Ipv6Block> {
        self.blocks.last().copied()
    }

    /// Returns whether a zone was given for an address that should not have one.
    #[must_use]
    pub const fn unexpected_zone(&self) -> bool {
        self.unexpected_zone
    }

    /// Returns the subnet the address belongs to.
    /// Multicast, loopback, and unspecified addresses have none.
    #[must_use]
    pub const fn subnet(&self) -> Option<&Ipv6Subnet> {
        self.subnet.as_ref()
    }
}

impl From<&Ipv6Input> for Ipv6Output {
    fn from(input: &Ipv6Input) -> Self {
        let blocks = Ipv6Block::lookup(input.address());

        // RFC 4007 section 11.1 says that zones should not be used on global or loopback addresses.
        let is_global = blocks
            .last()
            .is_some_and(|block| block.scope() == Scope::Global);
        let unexpected_zone =
            input.zone().is_some() && (is_global || input.address().is_loopback());

        Self {
            compressed: input.compressed(),
            expanded: input.expanded(),
            zone: input.zone().map(String::from),
            prefix_len: input.prefix_len(),
            blocks,
            unexpected_zone,
            subnet: Ipv6Subnet::new(input),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(input: &str) -> Ipv6Output {
        Ipv6Output::from(&input.parse().unwrap())
    }

    #[test]
    fn carries_over_input() {
        let output = output("fe80::1%eth0/64");

        assert_eq!(output.compressed(), "fe80::1");
        assert_eq!(output.expanded(), "fe80:0000:0000:0000:0000:0000:0000:0001");
        assert_eq!(output.zone(), Some("eth0"));
        assert_eq!(output.prefix_len(), Some(64));
    }

    #[test]
    fn leaves_missing_parts_empty() {
        let output = output("fe80::1");

        assert_eq!(output.zone(), None);
        assert_eq!(output.prefix_len(), None);
    }

    #[test]
    fn primary_is_most_specific_block() {
        let output = output("2001:db8::1");

        assert_eq!(output.blocks().len(), 2);
        assert_eq!(output.primary().map(Ipv6Block::name), Some("Documentation"));
    }

    #[test]
    fn unassigned_has_no_blocks() {
        let output = output("4000::1");

        assert_eq!(output.blocks().len(), 0);
        assert_eq!(output.primary(), None);
    }

    #[test]
    fn flags_zones_on_global_and_loopback_addresses() {
        let cases = [
            ("2001:db8::1%eth0", true),
            ("fd00::1%eth0", true),
            ("::1%lo", true),
            ("fe80::1%eth0", false),
            ("ff02::1%eth0", false),
            ("4000::1%eth0", false),
            ("2001:db8::1", false),
            ("::1", false),
        ];

        for (input, expected) in cases {
            assert_eq!(output(input).unexpected_zone(), expected, "{input}");
        }
    }
}
