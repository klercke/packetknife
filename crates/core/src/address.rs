//! IP address parsing.

use std::{error, fmt, net::Ipv6Addr, str::FromStr};

use crate::subnet::{DEFAULT_PREFIX_LEN, INTERFACE_ID_START};

/// An error returned when parsing an IPv6 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ipv6ParseError {
    /// The address is not a valid IPv6 address.
    InvalidAddress(String),
    /// The zone character (`%`) appears, with no zone string after it.
    EmptyZone,
    /// The prefix length character (`/`) appears, with no prefix length after it.
    EmptyPrefixLength,
    /// The given zone contained a `%`.
    InvalidZone(String),
    /// The given prefix length could not be parsed into an integer from 0-128 (inclusive).
    InvalidPrefixLength(String),
    /// The input was not given in the order "address, zone, prefix length".
    InvalidOrder(String),
}

impl fmt::Display for Ipv6ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress(s) => write!(f, "could not parse '{s}' into a valid IPv6 address"),
            Self::EmptyZone => write!(
                f,
                "the zone character '%' was given with no zone string after it"
            ),
            Self::EmptyPrefixLength => write!(
                f,
                "the prefix length character '/' was given with no prefix length after it"
            ),
            Self::InvalidZone(s) => write!(f, "the given zone string '{s}' contains '%'"),
            Self::InvalidPrefixLength(s) => write!(
                f,
                "the given prefix length '{s}' could not be parsed into an integer from 0-128 (inclusive)"
            ),
            Self::InvalidOrder(s) => write!(
                f,
                "the given input '{s}' was not in the order <addr>[%zone][/len]"
            ),
        }
    }
}

impl error::Error for Ipv6ParseError {}

/// An error returned when a site prefix does not suit the address it was given for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SitePrefixError {
    /// The address is not a global unicast address.
    NotGlobalUnicast,
    /// The site prefix is longer than the subnet prefix.
    TooLong {
        /// The length of the given site prefix.
        site: u8,
        /// The length of the subnet prefix.
        subnet: u8,
    },
}

impl fmt::Display for SitePrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotGlobalUnicast => write!(
                f,
                "a site prefix can only be given for a global unicast address (2000::/3)"
            ),
            Self::TooLong { site, subnet } => write!(
                f,
                "the site prefix /{site} is longer than the subnet prefix /{subnet}"
            ),
        }
    }
}

impl error::Error for SitePrefixError {}

/// Represents an IPv6 address, optionally in a given subnet or interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Input {
    /// The base address.
    address: Ipv6Addr,
    /// The optional zone for which the address is valid.
    zone: Option<String>,
    /// The length of the prefix portion of the address.
    prefix_len: Option<u8>,
    /// The length of the prefix that is shared by the whole site.
    site_prefix_len: Option<u8>,
}

impl Ipv6Input {
    /// Sets the length of the prefix that is shared by the whole site.
    ///
    /// # Errors
    ///
    /// Returns an error if the address is not global unicast, or if the site prefix is longer than
    /// the subnet prefix.
    pub fn with_site_prefix(self, site: u8) -> Result<Self, SitePrefixError> {
        // All global unicast addresses that IANA assigns are in 2000::/3.
        if self.address.to_bits() >> 125 != 1 {
            return Err(SitePrefixError::NotGlobalUnicast);
        }

        // The subnet ID ends where the interface ID starts, even if the prefix is longer than that.
        let subnet = self
            .prefix_len
            .unwrap_or(DEFAULT_PREFIX_LEN)
            .min(INTERFACE_ID_START);
        if site > subnet {
            return Err(SitePrefixError::TooLong { site, subnet });
        }

        Ok(Self {
            site_prefix_len: Some(site),
            ..self
        })
    }

    /// Returns `self`'s internal `Ipv6Addr`.
    #[must_use]
    pub const fn address(&self) -> Ipv6Addr {
        self.address
    }

    /// Returns `self`'s prefix length, if any.
    #[must_use]
    pub const fn prefix_len(&self) -> Option<u8> {
        self.prefix_len
    }

    /// Returns the length of the prefix that is shared by the whole site, if any.
    #[must_use]
    pub const fn site_prefix_len(&self) -> Option<u8> {
        self.site_prefix_len
    }

    /// Returns `self`'s zone, if any.
    #[must_use]
    pub fn zone(&self) -> Option<&str> {
        self.zone.as_deref()
    }

    /// Returns the RFC 5952-compliant fully-compressed form of `self`.
    #[must_use]
    pub fn compressed(&self) -> String {
        self.address.to_string()
    }

    /// Returns the fully-expanded form of `self`.
    #[must_use]
    pub fn expanded(&self) -> String {
        self.address
            .segments()
            .map(|segment| format!("{segment:04x}"))
            .join(":")
    }
}

/// Parses a prefix length, without its `/`.
///
/// # Errors
///
/// Returns an error if `s` is empty, or is not an integer from 0-128 (inclusive).
pub fn parse_prefix_len(s: &str) -> Result<u8, Ipv6ParseError> {
    if s.is_empty() {
        return Err(Ipv6ParseError::EmptyPrefixLength);
    }

    s.parse::<u8>()
        .ok()
        .filter(|&n| n <= 128 && !s.starts_with('+'))
        .ok_or_else(|| Ipv6ParseError::InvalidPrefixLength(s.to_string()))
}

impl FromStr for Ipv6Input {
    type Err = Ipv6ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        // Split the prefix length off from the address and zone part.
        let (addr_zone, prefix_len_in) = match s.split_once('/') {
            Some((addr_zone, prefix_len)) => (addr_zone, Some(prefix_len)),
            None => (s, None),
        };

        // If the prefix length part has a '%', the address was given in the wrong order.
        if prefix_len_in.is_some_and(|p| p.contains('%')) {
            return Err(Ipv6ParseError::InvalidOrder(s.to_string()));
        }

        // Split the zone off from the address.
        let (addr_in, zone_in) = match addr_zone.split_once('%') {
            Some((addr, zone)) => (addr, Some(zone)),
            None => (addr_zone, None),
        };

        // Try to convert the given address to an `Ipv6Addr`.
        let address = addr_in
            .parse()
            .map_err(|_| Ipv6ParseError::InvalidAddress(addr_in.to_string()))?;

        // Validate the zone.
        let zone = match zone_in {
            Some("") => return Err(Ipv6ParseError::EmptyZone),
            Some(z) if z.contains('%') => return Err(Ipv6ParseError::InvalidZone(z.to_string())),
            Some(z) => Some(z.to_string()),
            None => None,
        };

        // Validate the prefix length.
        let prefix_len = prefix_len_in.map(parse_prefix_len).transpose()?;

        Ok(Self {
            address,
            zone,
            prefix_len,
            site_prefix_len: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_input() {
        let cases = [
            // Address only.
            ("fe80::1", "fe80::1", None, None),
            ("::", "::", None, None),
            ("::1", "::1", None, None),
            // Address text forms from RFC 4291 section 2.2.
            (
                "2001:DB8:0:0:8:800:200C:417A",
                "2001:db8::8:800:200c:417a",
                None,
                None,
            ),
            ("::FFFF:129.144.52.38", "::ffff:8190:3426", None, None),
            // Prefix lengths, including the legal examples from RFC 4291 section 2.3.
            ("::/0", "::", None, Some(0)),
            ("::1/128", "::1", None, Some(128)),
            (
                "2001:0DB8:0000:CD30:0000:0000:0000:0000/60",
                "2001:db8:0:cd30::",
                None,
                Some(60),
            ),
            (
                "2001:0DB8::CD30:0:0:0:0/60",
                "2001:db8:0:cd30::",
                None,
                Some(60),
            ),
            ("2001:0DB8:0:CD30::/60", "2001:db8:0:cd30::", None, Some(60)),
            // Zones as names or numbers, from RFC 4007 section 11.2.
            ("fe80::1%eth0", "fe80::1", Some("eth0"), None),
            ("fe80::1%2", "fe80::1", Some("2"), None),
            ("ff02::1%eth0.100", "ff02::1", Some("eth0.100"), None),
            // Zone before prefix length, from RFC 4007 section 11.7.
            ("fe80::%2/64", "fe80::", Some("2"), Some(64)),
            ("fe80::1%eth0/64", "fe80::1", Some("eth0"), Some(64)),
            // RFC 9844 leaves the characters in a zone unrestricted.
            ("fe80::1%eth 0", "fe80::1", Some("eth 0"), None),
        ];

        for (input, address, zone, prefix_len) in cases {
            let expected = Ipv6Input {
                address: address.parse().unwrap(),
                zone: zone.map(str::to_string),
                prefix_len,
                site_prefix_len: None,
            };
            assert_eq!(input.parse(), Ok(expected), "{input}");
        }
    }

    #[test]
    fn rejects_invalid_input() {
        let invalid_address = |s: &str| Ipv6ParseError::InvalidAddress(s.to_string());
        let invalid_zone = |s: &str| Ipv6ParseError::InvalidZone(s.to_string());
        let invalid_prefix_len = |s: &str| Ipv6ParseError::InvalidPrefixLength(s.to_string());
        let invalid_order = |s: &str| Ipv6ParseError::InvalidOrder(s.to_string());

        let cases = [
            // Not IPv6 addresses.
            ("", invalid_address("")),
            ("foo", invalid_address("foo")),
            ("192.168.1.1", invalid_address("192.168.1.1")),
            (" fe80::1", invalid_address(" fe80::1")),
            ("2001::db8::1", invalid_address("2001::db8::1")),
            ("1:2:3:4:5:6:7:8:9", invalid_address("1:2:3:4:5:6:7:8:9")),
            // Trailing zeros dropped from a group, from RFC 4291 section 2.3.
            ("2001:0DB8:0:CD3/60", invalid_address("2001:0DB8:0:CD3")),
            // Missing addresses.
            ("%eth0", invalid_address("")),
            ("/64", invalid_address("")),
            // RFC 4007 section 11.2 requires a non-null zone that does not contain the delimiter.
            ("fe80::1%", Ipv6ParseError::EmptyZone),
            ("fe80::1%/64", Ipv6ParseError::EmptyZone),
            ("fe80::1%eth0%eth1", invalid_zone("eth0%eth1")),
            // RFC 4291 section 2.3 requires a decimal prefix length.
            ("fe80::1/", Ipv6ParseError::EmptyPrefixLength),
            ("fe80::1%eth0/", Ipv6ParseError::EmptyPrefixLength),
            ("fe80::1/abc", invalid_prefix_len("abc")),
            ("fe80::1/-1", invalid_prefix_len("-1")),
            ("fe80::1/+64", invalid_prefix_len("+64")),
            ("fe80::1/129", invalid_prefix_len("129")),
            ("fe80::1/256", invalid_prefix_len("256")),
            ("fe80::1/64/64", invalid_prefix_len("64/64")),
            // RFC 4007 section 11.7 puts the zone before the prefix length.
            ("fe80::1/64%eth0", invalid_order("fe80::1/64%eth0")),
        ];

        for (input, expected) in cases {
            assert_eq!(input.parse::<Ipv6Input>(), Err(expected), "{input}");
        }
    }

    #[test]
    fn validates_site_prefix() {
        let too_long = |site, subnet| Err(SitePrefixError::TooLong { site, subnet });
        let cases = [
            ("2001:db8::1/64", 48, Ok(Some(48))),
            ("2001:db8::1/48", 48, Ok(Some(48))),
            ("2001:db8::1", 64, Ok(Some(64))),
            ("2001:db8::1/127", 64, Ok(Some(64))),
            ("2001:db8::1/56", 60, too_long(60, 56)),
            // A missing length is assumed to be a /64.
            ("2001:db8::1", 65, too_long(65, 64)),
            // The interface ID cannot be part of the site prefix.
            ("2001:db8::1/127", 65, too_long(65, 64)),
            ("fd00::1/64", 48, Err(SitePrefixError::NotGlobalUnicast)),
            ("fe80::1/64", 48, Err(SitePrefixError::NotGlobalUnicast)),
            ("ff02::1", 48, Err(SitePrefixError::NotGlobalUnicast)),
            ("::1", 48, Err(SitePrefixError::NotGlobalUnicast)),
        ];

        for (input, site, expected) in cases {
            let result = input
                .parse::<Ipv6Input>()
                .unwrap()
                .with_site_prefix(site)
                .map(|input| input.site_prefix_len());
            assert_eq!(result, expected, "{input} with /{site}");
        }
    }

    #[test]
    fn formats_compressed_and_expanded() {
        let cases = [
            (
                "2001:db8::1",
                "2001:db8::1",
                "2001:0db8:0000:0000:0000:0000:0000:0001",
            ),
            // The longest run of zeros is compressed, wherever the input put its `::`.
            (
                "2001:db8::1:0:0:0:1",
                "2001:db8:0:1::1",
                "2001:0db8:0000:0001:0000:0000:0000:0001",
            ),
            ("::", "::", "0000:0000:0000:0000:0000:0000:0000:0000"),
            (
                "2001:DB8::ABCD",
                "2001:db8::abcd",
                "2001:0db8:0000:0000:0000:0000:0000:abcd",
            ),
            // The zone and prefix length are not part of either form.
            (
                "fe80::1%eth0/64",
                "fe80::1",
                "fe80:0000:0000:0000:0000:0000:0000:0001",
            ),
            // IPv4-mapped addresses keep their dotted form when compressed.
            (
                "::ffff:1.2.3.4",
                "::ffff:1.2.3.4",
                "0000:0000:0000:0000:0000:ffff:0102:0304",
            ),
        ];

        for (input, compressed, expanded) in cases {
            let parsed: Ipv6Input = input.parse().unwrap();
            assert_eq!(parsed.compressed(), compressed, "{input}");
            assert_eq!(parsed.expanded(), expanded, "{input}");
        }
    }
}
