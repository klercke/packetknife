//! Draws brackets around an address to show what each part of it means.

use std::fmt;

use anstyle::{AnsiColor, Style};
use packetknife_core::{Ipv6Field, Ipv6FieldKind, Ipv6Subnet};

use super::PLAIN;

/// A row of characters, each with its own style.
type Row = Vec<(char, Style)>;

/// Renders an expanded address and its prefix length, with brackets for its prefix and fields.
pub struct Brackets<'a> {
    /// The address in its fully-expanded form.
    pub expanded: &'a str,
    /// The subnet of the address.
    pub subnet: &'a Ipv6Subnet,
}

impl fmt::Display for Brackets<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let spans: Vec<Span> = self
            .subnet
            .fields()
            .iter()
            .copied()
            .map(Span::new)
            .collect();

        let mut address: Row = self
            .expanded
            .chars()
            .enumerate()
            .map(|(column, c)| (c, style_at(&spans, column)))
            .collect();
        let address_len = address.len();
        let prefix_len = format!("/{}", self.subnet.prefix_len());
        put(&mut address, address_len, &prefix_len, PLAIN);

        // A /0 has no bits in its prefix, so there is nothing to mark.
        if let Some(last_bit) = self.subnet.prefix_len().checked_sub(1) {
            let target = address_len + prefix_len.len() / 2;
            for row in prefix_rows(last_bit, target) {
                write_row(f, &row)?;
            }
        }
        write_row(f, &address)?;

        let brackets: Row = (0..address_len)
            .map(|column| (bracket_at(&spans, column), style_at(&spans, column)))
            .collect();
        write_row(f, &brackets)?;

        for row in label_rows(&spans) {
            write_row(f, &row)?;
        }

        Ok(())
    }
}

/// The columns that a field covers in an expanded address, and how to draw it.
struct Span {
    /// The column of the field's first hex digit.
    first: usize,
    /// The column of the field's last hex digit.
    last: usize,
    /// The label to draw under the bracket.
    label: &'static str,
    /// The style of the digits, bracket, and label.
    style: Style,
}

impl Span {
    /// Finds the columns that `field` covers.
    fn new(field: Ipv6Field) -> Self {
        let (label, color) = match field.kind() {
            Ipv6FieldKind::GlobalRoutingPrefix => ("global routing prefix", AnsiColor::Blue),
            Ipv6FieldKind::UniqueLocalPrefix => ("ULA prefix", AnsiColor::Magenta),
            Ipv6FieldKind::GlobalId => ("global ID", AnsiColor::Blue),
            Ipv6FieldKind::SubnetId => ("subnet ID", AnsiColor::Green),
            Ipv6FieldKind::SubnetPrefix => ("subnet prefix", AnsiColor::Blue),
            Ipv6FieldKind::InterfaceId => ("interface ID", AnsiColor::Yellow),
        };

        Self {
            first: column_of(field.start()),
            last: column_of(field.end() - 1),
            label,
            style: color.on_default(),
        }
    }

    /// Returns whether the field covers `column`.
    fn contains(&self, column: usize) -> bool {
        (self.first..=self.last).contains(&column)
    }

    /// Returns the column where the bracket points down to its label.
    const fn stem(&self) -> usize {
        usize::midpoint(self.first, self.last)
    }
}

/// Returns the column of the hex digit that holds `bit` in an expanded address.
fn column_of(bit: u8) -> usize {
    // Each digit is four bits, and there is a colon after every fourth digit.
    let digit = usize::from(bit / 4);
    digit + digit / 4
}

/// Returns the style of the field at `column`.
/// A digit shared by two fields takes the style of the first one.
/// Colons between fields belong to neither, so they are plain.
fn style_at(spans: &[Span], column: usize) -> Style {
    spans
        .iter()
        .find(|span| span.contains(column))
        .map_or(PLAIN, |span| span.style)
}

/// Returns the piece of bracket to draw at `column`.
fn bracket_at(spans: &[Span], column: usize) -> char {
    // Work out which directions have a line, since brackets that share a digit are joined.
    let (mut up, mut down, mut left, mut right) = (false, false, false, false);
    for span in spans.iter().filter(|span| span.contains(column)) {
        up |= column == span.first || column == span.last;
        down |= column == span.stem();
        left |= column > span.first;
        right |= column < span.last;
    }

    match (up, down, left, right) {
        (true, true, true, true) => '┼',
        (true, true, true, false) => '┤',
        (true, true, false, true) => '├',
        (true, false, true, true) => '┴',
        (true, false, true, false) => '╯',
        (true, false, false, true) => '╰',
        (false, true, true, true) => '┬',
        (false, false, true, true) => '─',
        (true, true, false, false) => '│',
        _ => ' ',
    }
}

/// Draws a bracket over the digits up to the one that holds `last_bit`, with a line from it to the
/// prefix length at the column `target`.
/// The prefix can end partway through a digit, so the length is what gives the exact boundary.
fn prefix_rows(last_bit: u8, target: usize) -> [Row; 2] {
    let last = column_of(last_bit);
    let stem = usize::midpoint(0, last);

    let mut line = Row::new();
    put(&mut line, stem, "╭", PLAIN);
    put(&mut line, stem + 1, &"─".repeat(target - stem - 1), PLAIN);
    put(&mut line, target, "╮", PLAIN);

    let mut bracket: Row = (0..=last)
        .map(|column| {
            let c = match (column == 0, column == last, column == stem) {
                (true, true, _) => '│',
                (true, false, true) => '├',
                (true, false, false) => '╭',
                (false, true, _) => '╮',
                (false, false, true) => '┴',
                (false, false, false) => '─',
            };
            (c, PLAIN)
        })
        .collect();
    put(&mut bracket, target, "│", PLAIN);

    [line, bracket]
}

/// Lays out the labels, moving any that do not fit onto lower rows.
fn label_rows(spans: &[Span]) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    // The leftmost column used so far in each row.
    let mut limits: Vec<usize> = Vec::new();

    // Going right to left means that a label only has to avoid what is to its right.
    for (i, span) in spans.iter().enumerate().rev() {
        let stem = span.stem();
        let len = span.label.len();

        // Stay clear of the next stem to the left, in case that label ends up on a lower row.
        let min_start = i
            .checked_sub(1)
            .map_or(0, |previous| stem.min(spans[previous].stem() + 2));
        let centered = stem.saturating_sub(len / 2).max(min_start);

        // Use the first row with enough space, keeping a gap before the next label.
        let row = limits
            .iter()
            .position(|limit| min_start + len < *limit)
            .unwrap_or(limits.len());
        if row == limits.len() {
            limits.push(usize::MAX);
            rows.push(Row::new());
        }
        let start = centered.min(limits[row] - 1 - len);

        for above in 0..row {
            put(&mut rows[above], stem, "│", span.style);
            limits[above] = stem;
        }
        put(&mut rows[row], start, span.label, span.style);
        limits[row] = start;
    }

    rows
}

/// Writes `text` into `row` starting at `column`, extending the row if it is too short.
fn put(row: &mut Row, column: usize, text: &str, style: Style) {
    for (column, c) in (column..).zip(text.chars()) {
        if row.len() <= column {
            row.resize(column + 1, (' ', PLAIN));
        }
        row[column] = (c, style);
    }
}

/// Writes an indented row and a newline, with one style code for each run of the same style.
fn write_row(f: &mut fmt::Formatter<'_>, row: &Row) -> fmt::Result {
    write!(f, "  ")?;
    for run in row.chunk_by(|(_, a), (_, b)| a == b) {
        let style = run[0].1;
        let text: String = run.iter().map(|(c, _)| c).collect();
        write!(f, "{style}{text}{style:#}")?;
    }
    writeln!(f)
}

#[cfg(test)]
mod tests {
    use packetknife_core::{Ipv6Input, Ipv6Output};

    use super::*;

    fn brackets(input: &str) -> String {
        let input: Ipv6Input = input.parse().unwrap();
        let output = Ipv6Output::from(&input);
        let brackets = Brackets {
            expanded: output.expanded(),
            subnet: output.subnet().unwrap(),
        };
        anstream::adapter::strip_str(&brackets.to_string()).to_string()
    }

    #[test]
    fn labels_each_field() {
        let expected = "           \
           ╭──────────────────────────────╮
  ╭────────┴────────╮                     │
  fd22:6892:1a2d:1234:0000:0000:0000:0100/64
  ├╯╰────┬─────╯ ╰┬─╯ ╰────────┬────────╯
  │ global ID subnet ID  interface ID
  ULA prefix
";

        assert_eq!(brackets("fd22:6892:1a2d:1234::100/64"), expected);
    }

    #[test]
    fn prefix_length_does_not_move_fields() {
        let expected = "        \
        ╭─────────────────────────────────╮
  ╭─────┴──────╮                          │
  fd22:6892:1a2d:1234:0000:0000:0000:0100/48
  ├╯╰────┬─────╯ ╰┬─╯ ╰────────┬────────╯
  │ global ID subnet ID  interface ID
  ULA prefix
";

        assert_eq!(brackets("fd22:6892:1a2d:1234::100/48"), expected);
    }

    #[test]
    fn rounds_prefix_up_to_a_whole_digit() {
        let expected = "           \
           ╭──────────────────────────────╮
  ╭────────┴────────╮                     │
  fd22:6892:1a2d:1234:0000:0000:0000:0100/61
  ├╯╰────┬─────╯ ╰┬─╯ ╰────────┬────────╯
  │ global ID subnet ID  interface ID
  ULA prefix
";

        assert_eq!(brackets("fd22:6892:1a2d:1234::100/61"), expected);
    }

    #[test]
    fn joins_fields_that_share_a_digit() {
        let expected = "                \
                ╭─────────────────────────╮
  ╭─────────────┴─────────────╮           │
  0064:ff9b:0000:0000:0000:0000:0000:0001/93
  ╰─────────────┬─────────────┴────┬────╯
          subnet prefix      interface ID
";

        assert_eq!(brackets("64:ff9b::1/93"), expected);
    }

    #[test]
    fn stacks_labels_that_do_not_fit() {
        let expected = "  \
  ╭───────────────────────────────────────╮
  │                                       │
  0064:ff9b:0000:0000:0000:0000:0000:0001/4
  │╰─────────────────┬──────────────────╯
  │            interface ID
  subnet prefix
";

        assert_eq!(brackets("64:ff9b::1/4"), expected);
    }

    #[test]
    fn every_length_fits_and_keeps_its_labels() {
        for address in ["fd00::1", "2001:db8::1", "64:ff9b::1"] {
            for len in 0..=128 {
                let input: Ipv6Input = format!("{address}/{len}").parse().unwrap();
                let output = Ipv6Output::from(&input);
                let drawing = brackets(&format!("{address}/{len}"));

                for field in output.subnet().unwrap().fields() {
                    let label = Span::new(*field).label;
                    assert_eq!(drawing.matches(label).count(), 1, "/{len}:\n{drawing}");
                }
                for line in drawing.lines() {
                    assert!(line.chars().count() <= 80, "/{len}:\n{drawing}");
                    assert_eq!(line, line.trim_end(), "/{len}:\n{drawing}");
                }
            }
        }
    }
}
