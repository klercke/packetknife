//! Tools for matching an IP address to one or more designated blocks.

use std::net::Ipv6Addr;

/// Whether a block is globally reachable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobalReachability {
    /// The block is globally reachable.
    Reachable,
    /// The block is not globally reachable, but may be locally reachable.
    Unreachable,
    /// The block's reachability is undefined.
    NotApplicable,
}

/// The scope at which a block is unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Addresses in the block are valid only on a single link.
    LinkLocal,
    /// Addresses in the block are valid only within a single site.
    SiteLocal,
    /// Addresses in the block are globally unique.
    Global,
    /// The block's scope depends on the address.
    Variable,
    /// The block's scope is undefined.
    NotApplicable,
}

/// An IPv6 address block and associated metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Block {
    /// The first IPv6 address in the block.
    start: Ipv6Addr,
    /// The length of the network prefix in bits.
    prefix_len: u8,
    /// The block's common name.
    name: &'static str,
    /// The RFC that defines this block.
    rfc: u16,
    /// Whether the block is globally reachable.
    reachability: GlobalReachability,
    /// Where this block can be used.
    scope: Scope,
}

impl Ipv6Block {
    /// Build a new block.
    const fn new(
        start: Ipv6Addr,
        prefix_len: u8,
        name: &'static str,
        rfc: u16,
        reachability: GlobalReachability,
        scope: Scope,
    ) -> Self {
        assert!(prefix_len <= 128);
        assert!(prefix_len >= 1);
        assert!(start.to_bits().trailing_zeros() >= 128 - prefix_len as u32);

        Self {
            start,
            prefix_len,
            name,
            rfc,
            reachability,
            scope,
        }
    }

    /// Returns `self`'s start address.
    #[must_use]
    pub const fn start(&self) -> Ipv6Addr {
        self.start
    }

    /// Returns `self`'s prefix length.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `self`'s name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Returns `self`'s RFC number.
    #[must_use]
    pub const fn rfc(&self) -> u16 {
        self.rfc
    }

    /// Returns `self`'s reachability.
    #[must_use]
    pub const fn reachability(&self) -> GlobalReachability {
        self.reachability
    }

    /// Returns `self`'s scope.
    #[must_use]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// Given an address, checks if the block contains it.
    const fn contains(&self, addr: Ipv6Addr) -> bool {
        // Shifting an address right by the number of bits after the prefix gives only the prefix bits.
        // If this matches, the address is in the block.
        let shift = 128 - self.prefix_len;
        self.start.to_bits() >> shift == addr.to_bits() >> shift
    }

    /// Looks up which block(s) an IPv6 address exists within.
    /// Returns all matching blocks in order of least specific to most specific.
    /// `.last()` will give the primary match.
    #[must_use]
    pub fn lookup(addr: Ipv6Addr) -> Vec<&'static Self> {
        // RFC 4291 section 2.5.5.1 specifies that "the IPv4 address used... must be a
        // globally-unique IPv4 unicast address", so `::` (unspecified) and `::1` (loopback) must be
        // excluded from the IPv4-compatible block.
        let special_address = addr.is_loopback() || addr.is_unspecified();

        IPV6_BLOCKS
            .iter()
            .filter(|&row| row.contains(addr) && !(row.prefix_len != 128 && special_address))
            .collect()
    }
}

/// A table of all well-known IPv6 blocks.
/// The table is ordered.
/// More specific blocks come after the blocks that contain them.
#[rustfmt::skip]
static IPV6_BLOCKS: &[Ipv6Block] = &[
    Ipv6Block::new(Ipv6Addr::UNSPECIFIED,                              96,  "IPv4-compatible (deprecated)",                 4291, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::UNSPECIFIED,                              128, "Unspecified",                                  4291, GlobalReachability::Unreachable,   Scope::NotApplicable),
    Ipv6Block::new(Ipv6Addr::LOCALHOST,                                128, "Loopback",                                     4291, GlobalReachability::Unreachable,   Scope::LinkLocal),
    Ipv6Block::new(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),         96,  "IPv4-mapped",                                  4291, GlobalReachability::Unreachable,   Scope::Variable),
    Ipv6Block::new(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),      96,  "IPv4-IPv6 translation",                        6052, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, 0, 0),      48,  "Local-use IPv4-IPv6 translation",              8215, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x100, 0, 0, 0, 0, 0, 0, 0),          64,  "Discard-only",                                 6666, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x100, 0, 0, 1, 0, 0, 0, 0),          64,  "Dummy prefix",                                 9780, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0),         3,   "Global unicast",                               4291, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),         23,  "IETF protocol assignments",                    2928, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0),         32,  "Teredo",                                       4380, GlobalReachability::NotApplicable, Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 1),         128, "Port Control Protocol anycast",                7723, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 2),         128, "TURN anycast",                                 8155, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 1, 0, 0, 0, 0, 0, 3),         128, "DNS-SD Service Registration Protocol anycast", 9665, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0),         48,  "Benchmarking",                                 5180, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 3, 0, 0, 0, 0, 0, 0),         32,  "AMT",                                          7450, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 4, 0x112, 0, 0, 0, 0, 0),     48,  "AS112-v6",                                     7535, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 0x10, 0, 0, 0, 0, 0, 0),      28,  "ORCHID (deprecated)",                          4843, GlobalReachability::NotApplicable, Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 0x20, 0, 0, 0, 0, 0, 0),      28,  "ORCHIDv2",                                     7343, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 0x30, 0, 0, 0, 0, 0, 0),      28,  "Drone Remote ID entity tags",                  9374, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),     32,  "Documentation",                                3849, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),         16,  "6to4",                                         3056, GlobalReachability::NotApplicable, Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0), 48,  "Direct delegation AS112 service",              7534, GlobalReachability::Reachable,     Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0),         20,  "Documentation",                                9637, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0x5f00, 0, 0, 0, 0, 0, 0, 0),         16,  "SRv6 SIDs",                                    9602, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),         7,   "Unique local",                                 4193, GlobalReachability::Unreachable,   Scope::Global),
    Ipv6Block::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),         10,  "Link-local",                                   4291, GlobalReachability::Unreachable,   Scope::LinkLocal),
    Ipv6Block::new(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0),         10,  "Site-local (deprecated)",                      4291, GlobalReachability::Unreachable,   Scope::SiteLocal),
    Ipv6Block::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),         8,   "Multicast",                                    4291, GlobalReachability::NotApplicable, Scope::Variable),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_respects_block_boundaries() {
        for block in IPV6_BLOCKS {
            let host_mask = (1_u128 << (128 - block.prefix_len)) - 1;
            let start = block.start.to_bits();
            let end = start | host_mask;

            // `::` and `::1` are not IPv4-compatible, so that block's first match is `::2`.
            let first = if block.name.starts_with("IPv4-compatible") {
                2
            } else {
                start
            };

            for inside in [first, end] {
                let addr = Ipv6Addr::from_bits(inside);
                let matches = Ipv6Block::lookup(addr);
                assert!(
                    matches.contains(&block),
                    "{addr} should match {}",
                    block.name
                );
                assert!(
                    matches.is_sorted_by_key(|block| block.prefix_len),
                    "{addr} should match broadest first"
                );
            }

            let neighbors = [start.checked_sub(1), end.checked_add(1)];
            for outside in neighbors.into_iter().flatten() {
                let addr = Ipv6Addr::from_bits(outside);
                assert!(
                    !Ipv6Block::lookup(addr).contains(&block),
                    "{addr} should not match {}",
                    block.name
                );
            }
        }
    }

    #[test]
    fn lookup_orders_broadest_to_most_specific() {
        let cases: &[(&str, &[&str])] = &[
            // One match.
            ("2a00::1", &["Global unicast"]),
            ("fd00::1", &["Unique local"]),
            ("fe80::1", &["Link-local"]),
            ("ff02::1", &["Multicast"]),
            ("::ffff:1.2.3.4", &["IPv4-mapped"]),
            ("::1.2.3.4", &["IPv4-compatible (deprecated)"]),
            // Excluded from the IPv4-compatible block by RFC 4291 section 2.5.5.1.
            ("::", &["Unspecified"]),
            ("::1", &["Loopback"]),
            // Overlapping blocks.
            ("2001:db8::1", &["Global unicast", "Documentation"]),
            ("3fff::1", &["Global unicast", "Documentation"]),
            (
                "2001::1",
                &["Global unicast", "IETF protocol assignments", "Teredo"],
            ),
            (
                "2001:1::1",
                &[
                    "Global unicast",
                    "IETF protocol assignments",
                    "Port Control Protocol anycast",
                ],
            ),
            // Unassigned.
            ("4000::1", &[]),
        ];

        for (addr, expected) in cases {
            let names: Vec<_> = Ipv6Block::lookup(addr.parse().unwrap())
                .iter()
                .map(|block| block.name)
                .collect();
            assert_eq!(names, *expected, "{addr}");
        }
    }
}
