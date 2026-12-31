//! The subnet of an IPv6 address and the fields that the address is divided into.

use std::net::Ipv6Addr;

use crate::Ipv6Input;

/// The prefix length to assume when none is given.
pub const DEFAULT_PREFIX_LEN: u8 = 64;

/// The first bit of the interface ID in almost all unicast addresses (RFC 4291 section 2.5.1).
pub const INTERFACE_ID_START: u8 = 64;

/// What a field of an IPv6 address represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6FieldKind {
    /// The part of the address shared by a whole site (RFC 4291 section 2.5.4).
    GlobalRoutingPrefix,
    /// The fixed prefix and L bit of a unique local address (RFC 4193 section 3.1).
    UniqueLocalPrefix,
    /// The random identifier of a unique local address (RFC 4193 section 3.1).
    GlobalId,
    /// The subnet within a site.
    SubnetId,
    /// The whole network part of an address whose site prefix is not known (RFC 4291 section 2.5).
    SubnetPrefix,
    /// The interface within a subnet.
    InterfaceId,
}

/// Represents a named range of bits in an IPv6 address.
/// Bit 0 is the most significant bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Field {
    /// What the field represents.
    kind: Ipv6FieldKind,
    /// The first bit of the field.
    start: u8,
    /// The bit after the last bit of the field.
    end: u8,
}

impl Ipv6Field {
    /// Returns what the field represents.
    #[must_use]
    pub const fn kind(&self) -> Ipv6FieldKind {
        self.kind
    }

    /// Returns the first bit of the field.
    #[must_use]
    pub const fn start(&self) -> u8 {
        self.start
    }

    /// Returns the bit after the last bit of the field.
    #[must_use]
    pub const fn end(&self) -> u8 {
        self.end
    }
}

/// Represents the subnet that an IPv6 address belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Subnet {
    /// The first address in the subnet.
    network: Ipv6Addr,
    /// The length of the subnet prefix.
    prefix_len: u8,
    /// Whether the prefix length was assumed because none was given.
    assumed: bool,
    /// The first address in the site and the length of its prefix, if the site is known.
    site: Option<(Ipv6Addr, u8)>,
    /// The fields of the address, in order and without empty ones.
    fields: Vec<Ipv6Field>,
}

impl Ipv6Subnet {
    /// Divides the address in `input` into its fields, assuming a /64 if it has no prefix length.
    /// Multicast, loopback, and unspecified addresses have no subnet.
    #[must_use]
    pub fn new(input: &Ipv6Input) -> Option<Self> {
        let address = input.address();
        if address.is_multicast() || address.is_loopback() || address.is_unspecified() {
            return None;
        }

        let prefix_len = input.prefix_len().unwrap_or(DEFAULT_PREFIX_LEN);

        // The interface ID is always 64 bits long, whatever the prefix length is.
        // Only addresses that start with the bits 000 are exempt (RFC 4291 section 2.5.1).
        let interface_start = if address.to_bits() >> 125 == 0 {
            prefix_len
        } else {
            INTERFACE_ID_START
        };

        // The fields of the address and where each one ends.
        let layout: &[(Ipv6FieldKind, u8)] = if address.is_unique_local() {
            &[
                (Ipv6FieldKind::UniqueLocalPrefix, 8),
                (Ipv6FieldKind::GlobalId, 48),
                (Ipv6FieldKind::SubnetId, interface_start),
                (Ipv6FieldKind::InterfaceId, 128),
            ]
        } else if let Some(site) = input.site_prefix_len() {
            &[
                (Ipv6FieldKind::GlobalRoutingPrefix, site),
                (Ipv6FieldKind::SubnetId, interface_start),
                (Ipv6FieldKind::InterfaceId, 128),
            ]
        } else {
            &[
                (Ipv6FieldKind::SubnetPrefix, interface_start),
                (Ipv6FieldKind::InterfaceId, 128),
            ]
        };

        let mut fields = Vec::new();
        let mut start = 0;
        for &(kind, end) in layout {
            if start < end {
                fields.push(Ipv6Field { kind, start, end });
            }
            start = end;
        }

        Some(Self {
            network: network_of(address, prefix_len),
            prefix_len,
            assumed: input.prefix_len().is_none(),
            site: input
                .site_prefix_len()
                .map(|len| (network_of(address, len), len)),
            fields,
        })
    }

    /// Returns the first address in the subnet.
    #[must_use]
    pub const fn network(&self) -> Ipv6Addr {
        self.network
    }

    /// Returns the length of the subnet prefix.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns whether the prefix length was assumed because none was given.
    #[must_use]
    pub const fn assumed(&self) -> bool {
        self.assumed
    }

    /// Returns the first address in the site and the length of its prefix, if the site is known.
    #[must_use]
    pub const fn site(&self) -> Option<(Ipv6Addr, u8)> {
        self.site
    }

    /// Returns the number of addresses in the subnet, as a power of two.
    #[must_use]
    pub const fn addresses_log2(&self) -> u8 {
        128 - self.prefix_len
    }

    /// Returns the number of /64s in the subnet, as a power of two.
    /// Only subnets larger than a /64 have one.
    #[must_use]
    pub const fn slash_64s_log2(&self) -> Option<u8> {
        if self.prefix_len < 64 {
            Some(64 - self.prefix_len)
        } else {
            None
        }
    }

    /// Returns the fields of the address, in order and without empty ones.
    #[must_use]
    pub fn fields(&self) -> &[Ipv6Field] {
        &self.fields
    }
}

/// Returns the first address that shares the first `prefix_len` bits of `address`.
fn network_of(address: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    // Keep only the bits in the prefix.
    // A /0 shifts out every bit, which `<<` does not allow.
    let mask = u128::MAX
        .checked_shl(u32::from(128 - prefix_len))
        .unwrap_or(0);
    Ipv6Addr::from_bits(address.to_bits() & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A field's kind, start, and end.
    type Field = (Ipv6FieldKind, u8, u8);

    fn subnet(input: &str) -> Option<Ipv6Subnet> {
        Ipv6Subnet::new(&input.parse().unwrap())
    }

    #[test]
    fn divides_addresses_into_fields() {
        use Ipv6FieldKind::{GlobalId, InterfaceId, SubnetId, SubnetPrefix, UniqueLocalPrefix};

        let unique_local: &[Field] = &[
            (UniqueLocalPrefix, 0, 8),
            (GlobalId, 8, 48),
            (SubnetId, 48, 64),
            (InterfaceId, 64, 128),
        ];
        let unicast: &[Field] = &[(SubnetPrefix, 0, 64), (InterfaceId, 64, 128)];

        let cases = [
            // The prefix length does not move the fields.
            ("fd00::1", unique_local),
            ("fd00::1/7", unique_local),
            ("fd00::1/48", unique_local),
            ("fd00::1/61", unique_local),
            ("fd00::1/64", unique_local),
            ("fd00::1/128", unique_local),
            ("2001:db8::1", unicast),
            ("2001:db8::1/0", unicast),
            ("2001:db8::1/56", unicast),
            ("2001:db8::1/127", unicast),
            ("fe80::1/10", unicast),
            // Addresses that start with 000 can have an interface ID of any length.
            (
                "64:ff9b::1/96",
                &[(SubnetPrefix, 0, 96), (InterfaceId, 96, 128)],
            ),
            ("64:ff9b::1/128", &[(SubnetPrefix, 0, 128)]),
            ("64:ff9b::1/0", &[(InterfaceId, 0, 128)]),
        ];

        for (input, expected) in cases {
            let subnet = subnet(input).unwrap();
            let fields: Vec<Field> = subnet
                .fields()
                .iter()
                .map(|field| (field.kind(), field.start(), field.end()))
                .collect();
            assert_eq!(fields, expected, "{input}");
        }
    }

    #[test]
    fn site_prefix_splits_off_a_subnet_id() {
        use Ipv6FieldKind::{GlobalRoutingPrefix, InterfaceId, SubnetId};

        let cases: [(u8, &str, &[Field]); 3] = [
            (
                48,
                "2001:db8:1::",
                &[
                    (GlobalRoutingPrefix, 0, 48),
                    (SubnetId, 48, 64),
                    (InterfaceId, 64, 128),
                ],
            ),
            (
                45,
                "2001:db8::",
                &[
                    (GlobalRoutingPrefix, 0, 45),
                    (SubnetId, 45, 64),
                    (InterfaceId, 64, 128),
                ],
            ),
            // A site with a single /64 has no subnet ID.
            (
                64,
                "2001:db8:1:2::",
                &[(GlobalRoutingPrefix, 0, 64), (InterfaceId, 64, 128)],
            ),
        ];

        for (site, network, expected) in cases {
            let input: Ipv6Input = "2001:db8:1:2::1".parse().unwrap();
            let subnet = Ipv6Subnet::new(&input.with_site_prefix(site).unwrap()).unwrap();
            let fields: Vec<Field> = subnet
                .fields()
                .iter()
                .map(|field| (field.kind(), field.start(), field.end()))
                .collect();

            assert_eq!(subnet.site(), Some((network.parse().unwrap(), site)));
            assert_eq!(fields, expected, "/{site}");
        }

        assert_eq!(subnet("2001:db8:1:2::1").unwrap().site(), None);
    }

    #[test]
    fn assumes_a_64_when_no_length_is_given() {
        let assumed = subnet("2001:db8::1").unwrap();
        assert_eq!(assumed.prefix_len(), 64);
        assert!(assumed.assumed());

        let given = subnet("2001:db8::1/64").unwrap();
        assert_eq!(given.prefix_len(), 64);
        assert!(!given.assumed());
        assert_eq!(given.fields(), assumed.fields());
    }

    #[test]
    fn computes_network_and_size() {
        let cases = [
            ("2001:db8:1:2:3:4:5:6/48", "2001:db8:1::", 80, Some(16)),
            ("2001:db8:1:2ff:3:4:5:6/56", "2001:db8:1:200::", 72, Some(8)),
            // The boundary falls inside a hex digit.
            ("2001:db8:1:f:3:4:5:6/61", "2001:db8:1:8::", 67, Some(3)),
            ("2001:db8:1:2:3:4:5:6/63", "2001:db8:1:2::", 65, Some(1)),
            ("2001:db8:1:2:3:4:5:6/64", "2001:db8:1:2::", 64, None),
            ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::", 64, None),
            ("2001:db8::7/127", "2001:db8::6", 1, None),
            ("2001:db8::7/128", "2001:db8::7", 0, None),
            ("2001:db8::7/0", "::", 128, Some(64)),
        ];

        for (input, network, addresses, slash_64s) in cases {
            let subnet = subnet(input).unwrap();
            assert_eq!(subnet.network().to_string(), network, "{input}");
            assert_eq!(subnet.addresses_log2(), addresses, "{input}");
            assert_eq!(subnet.slash_64s_log2(), slash_64s, "{input}");
        }
    }

    #[test]
    fn some_addresses_have_no_subnet() {
        for input in ["ff02::1", "::1", "::", "ff02::1/64", "::1/128", "::/0"] {
            assert_eq!(subnet(input), None, "{input}");
        }
    }
}
