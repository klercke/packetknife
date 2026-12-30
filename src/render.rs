//! Renderers that turn decoded data into text.

use anstyle::{AnsiColor, Style};
use std::fmt;

use packetknife_core::{GlobalReachability, Ipv6Block, Ipv6Output, Scope};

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

        // The two units of metadata that always exist.
        let mut metadata = vec![
            ("Compressed", self.0.compressed(), ADDRESS),
            ("Expanded", self.0.expanded(), ADDRESS),
        ];

        // Add the zone if there is one.
        if let Some(zone) = self.0.zone() {
            metadata.push(("Zone", zone, PLAIN));
        }

        // Add scope and reachability if there's a primary block.
        if let Some(block) = self.0.primary() {
            metadata.push(("Scope", scope_label(block.scope()), PLAIN));
            metadata.push((
                "Globally reachable",
                reachability_label(block.reachability()),
                PLAIN,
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
        for (label, value, style) in metadata {
            write!(
                f,
                "\n  {MUTED}{label:label_width$}{MUTED:#}  {style}{value}{style:#}"
            )?;
        }

        Ok(())
    }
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
    format!("{indent}└── {}", block.name())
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
        let expected = "  \
  Global unicast                 2000::/3   RFC 4291
  └── IETF protocol assignments  2001::/23  RFC 2928
      └── Teredo                 2001::/32  RFC 4380

  Compressed          2001::1
  Expanded            2001:0000:0000:0000:0000:0000:0000:0001
  Scope               global
  Globally reachable  N/A";

        assert_eq!(pretty("2001::1"), expected);
    }

    #[test]
    fn pretty_shows_zone_when_given() {
        let expected = "  \
  Link-local  fe80::/10  RFC 4291

  Compressed          fe80::1
  Expanded            fe80:0000:0000:0000:0000:0000:0000:0001
  Zone                eth0
  Scope               link-local
  Globally reachable  no";

        assert_eq!(pretty("fe80::1%eth0/64"), expected);
    }

    #[test]
    fn pretty_omits_scope_when_unassigned() {
        let expected = "  \
  Unassigned

  Compressed  4000::1
  Expanded    4000:0000:0000:0000:0000:0000:0000:0001";

        assert_eq!(pretty("4000::1"), expected);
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
