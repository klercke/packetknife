//! Renderers that turn decoded data into text.

use std::fmt;

use anstyle::{AnsiColor, Style};
use packetknife_core::{GlobalReachability, Ipv6Block, Ipv6Output, Scope};

mod brackets;

use brackets::Brackets;

/// The style used for the most specific block.
const PRIMARY: Style = Style::new().bold();
/// The style used for row labels.
const MUTED: Style = Style::new().dimmed();
/// The style of the address itself (in the color that `ip` uses for IPv6).
const ADDRESS: Style = AnsiColor::Blue.on_default().bold();
/// The style for everything else.
const PLAIN: Style = Style::new();

/// Renders an address for people to read.
pub struct Pretty<'a>(pub &'a Ipv6Output);

impl fmt::Display for Pretty<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Draw the address and what each part of it means, with a blank line after it.
        if let Some(subnet) = self.0.subnet() {
            let brackets = Brackets {
                expanded: self.0.expanded(),
                subnet,
            };
            writeln!(f, "{brackets}")?;
        } else {
            writeln!(f, "  {}\n", address(self.0.expanded()))?;
        }

        let blocks = self.0.blocks();

        // Build the tree of block labels.
        let tree: Vec<String> = blocks
            .iter()
            .enumerate()
            .map(|(depth, &block)| tree_label(block, depth))
            .collect();

        // Find the max width of each column for alignment purposes.
        let tree_width = tree.iter().map(|s| s.chars().count()).max().unwrap_or(0);
        let prefix_width = blocks
            .iter()
            .map(|block| format!("{}/{}", block.start(), block.prefix_len()).len())
            .max()
            .unwrap_or(0);

        // Write each block's name, prefix, and RFC, all column-aligned.
        // The names are printed as a tree.
        for (&block, label) in blocks.iter().zip(&tree) {
            let style = if Some(block) == self.0.primary() {
                PRIMARY
            } else {
                PLAIN
            };
            let start_style = style.fg_color(ADDRESS.get_fg_color());

            // Only the address is colored, so the length is padded to fill the rest of the column.
            let start = block.start().to_string();
            let len = format!("/{}", block.prefix_len());
            let len_width = prefix_width - start.len();

            writeln!(
                f,
                "  {style}{label:tree_width$}{style:#}  \
                 {start_style}{start}{start_style:#}{style}{len:len_width$}  RFC {}{style:#}",
                block.rfc()
            )?;
        }

        // If an address doesn't exist in any blocks, say so.
        if blocks.is_empty() {
            writeln!(f, "  Unassigned")?;
        }

        // The compressed form always exists.
        let mut metadata = vec![("Compressed", address(self.0.compressed()))];

        // Add the zone if there is one.
        if let Some(zone) = self.0.zone() {
            metadata.push(("Zone", zone.to_string()));
        }

        // Add the site and network if the address can have a subnet.
        if let Some(subnet) = self.0.subnet() {
            if let Some((site, len)) = subnet.site() {
                metadata.push(("Site", format!("{}/{len}", address(site))));
            }

            let network = address(subnet.network());
            let assumed = if subnet.assumed() { " (assumed)" } else { "" };
            metadata.push((
                "Network",
                format!("{network}/{}{assumed}", subnet.prefix_len()),
            ));
            metadata.push(("Addresses", format!("2^{}", subnet.addresses_log2())));

            if let Some(count) = subnet.slash_64s_log2() {
                metadata.push(("/64 subnets", format!("2^{count}")));
            }
        }

        // Add scope and reachability if there's a primary block.
        if let Some(block) = self.0.primary() {
            metadata.push(("Scope", scope_label(block.scope()).to_string()));
            metadata.push((
                "Globally reachable",
                reachability_label(block.reachability()).to_string(),
            ));
        }

        let label_width = metadata
            .iter()
            .map(|(label, ..)| label.len())
            .max()
            .unwrap_or(0);

        // Print each unit of metadata.
        // Each one starts with its newline, which leaves a blank line after the tree and no
        // trailing newline.
        for (label, value) in metadata {
            write!(f, "\n  {MUTED}{label:label_width$}{MUTED:#}  {value}")?;
        }

        Ok(())
    }
}

/// Returns an address in the address style.
fn address(address: impl fmt::Display) -> String {
    format!("{ADDRESS}{address}{ADDRESS:#}")
}

/// Returns the label for a scope.
const fn scope_label(scope: Scope) -> &'static str {
    match scope {
        Scope::LinkLocal => "link-local",
        Scope::SiteLocal => "site-local",
        Scope::Global => "global",
        Scope::Variable => "varies by address",
        Scope::NotApplicable => "none",
    }
}

/// Returns the label for whether a block is globally reachable.
const fn reachability_label(reachability: GlobalReachability) -> &'static str {
    match reachability {
        GlobalReachability::Reachable => "yes",
        GlobalReachability::Unreachable => "no",
        GlobalReachability::NotApplicable => "N/A",
    }
}

/// Returns a block's name, indented and branched to show its depth in the tree.
fn tree_label(block: &Ipv6Block, depth: usize) -> String {
    if depth == 0 {
        return block.name().to_string();
    }

    let indent = "    ".repeat(depth - 1);
    format!("{indent}╰── {}", block.name())
}

#[cfg(test)]
mod tests {
    use packetknife_core::Ipv6Input;

    use super::*;

    fn pretty(input: &str) -> String {
        let input: Ipv6Input = input.parse().unwrap();
        let output = Pretty(&Ipv6Output::from(&input)).to_string();
        anstream::adapter::strip_str(&output).to_string()
    }

    #[test]
    fn pretty_draws_nested_blocks_as_a_tree() {
        let expected = "           \
           ╭──────────────────────────────╮
  ╭────────┴────────╮                     │
  2001:0000:0000:0000:0000:0000:0000:0001/64
  ╰────────┬────────╯ ╰────────┬────────╯
     subnet prefix       interface ID

  Global unicast                 2000::/3   RFC 4291
  ╰── IETF protocol assignments  2001::/23  RFC 2928
      ╰── Teredo                 2001::/32  RFC 4380

  Compressed          2001::1
  Network             2001::/64 (assumed)
  Addresses           2^64
  Scope               global
  Globally reachable  N/A";

        assert_eq!(pretty("2001::1"), expected);
    }

    #[test]
    fn pretty_shows_zone_when_given() {
        let expected = "           \
           ╭──────────────────────────────╮
  ╭────────┴────────╮                     │
  fe80:0000:0000:0000:0000:0000:0000:0001/64
  ╰────────┬────────╯ ╰────────┬────────╯
     subnet prefix       interface ID

  Link-local  fe80::/10  RFC 4291

  Compressed          fe80::1
  Zone                eth0
  Network             fe80::/64
  Addresses           2^64
  Scope               link-local
  Globally reachable  no";

        assert_eq!(pretty("fe80::1%eth0/64"), expected);
    }

    #[test]
    fn pretty_omits_scope_when_unassigned() {
        let expected = "           \
           ╭──────────────────────────────╮
  ╭────────┴────────╮                     │
  4000:0000:0000:0000:0000:0000:0000:0001/64
  ╰────────┬────────╯ ╰────────┬────────╯
     subnet prefix       interface ID

  Unassigned

  Compressed  4000::1
  Network     4000::/64 (assumed)
  Addresses   2^64";

        assert_eq!(pretty("4000::1"), expected);
    }

    #[test]
    fn pretty_counts_64s_in_large_subnets() {
        let expected = "\n  \
  Network             2001:db8:1::/48
  Addresses           2^80
  /64 subnets         2^16
";

        assert!(pretty("2001:db8:1::1/48").contains(expected));
        assert!(!pretty("2001:db8:1::1/64").contains("/64 subnets"));
    }

    #[test]
    fn pretty_shows_site_when_given() {
        let input: Ipv6Input = "2001:db8:1:2::1".parse().unwrap();
        let input = input.with_site_prefix(45).unwrap();
        let output = Pretty(&Ipv6Output::from(&input)).to_string();
        let output = anstream::adapter::strip_str(&output).to_string();

        assert!(output.contains("\n  Site                2001:db8::/45\n  Network "));
        assert!(!pretty("2001:db8:1:2::1").contains("Site"));
    }

    #[test]
    fn pretty_omits_network_without_a_subnet() {
        let output = pretty("ff02::1");
        assert!(output.starts_with("  ff02:0000:0000:0000:0000:0000:0000:0001\n\n"));
        assert!(!output.contains("Network"));
    }

    #[test]
    fn pretty_labels_scope_and_reachability() {
        let cases = [
            ("2a00::1", "global", "yes"),
            ("2001:db8::1", "global", "no"),
            ("fd00::1", "global", "no"),
            ("fe80::1", "link-local", "no"),
            ("fec0::1", "site-local", "no"),
            ("ff02::1", "varies by address", "N/A"),
            ("::", "none", "no"),
        ];

        for (input, scope, reachable) in cases {
            let expected =
                format!("\n  Scope               {scope}\n  Globally reachable  {reachable}");
            let output = pretty(input);
            assert!(output.ends_with(&expected), "{input}:\n{output}");
        }
    }
}
