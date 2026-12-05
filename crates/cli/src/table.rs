//! Text laid out for a terminal: the table of `list` and titles in
//! columns. Widths count characters, which is right for everything but
//! wide (CJK) and combining ones; those only misalign their own row.

use std::os::fd::AsFd;

const GAP: &str = "  ";

/// How many columns the terminal behind `stream` has; `None` when it is
/// not a terminal (a pipe, a file).
pub fn terminal_width(stream: impl AsFd) -> Option<usize> {
    let size = rustix::termios::tcgetwinsize(stream).ok()?;
    (size.ws_col > 0).then_some(usize::from(size.ws_col))
}

/// `text` safe to print: a control character in a title (agent-made items
/// are written by programs) could move the cursor or forge a row.
pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .collect()
}

/// `text` in at most `max` characters, the last one `…` when cut.
pub fn shorten(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut short: String = text.chars().take(max.saturating_sub(1)).collect();
    if max > 0 {
        short.push('…');
    }
    short
}

/// The lines of a table: `header`, then `rows`, columns padded. With a
/// `limit`, columns are narrowed until the table is that wide: the ones
/// in `narrow`, in that order, each no further than its floor. A table
/// that still does not fit is left to the terminal to wrap.
pub fn table(
    header: &[&str],
    rows: &[Vec<String>],
    narrow: &[(usize, usize)],
    limit: Option<usize>,
) -> Vec<String> {
    let rows: Vec<Vec<String>> = std::iter::once(header.iter().map(|&h| h.to_owned()).collect())
        .chain(
            rows.iter()
                .map(|row| row.iter().map(|c| clean(c)).collect()),
        )
        .collect();
    let mut widths: Vec<usize> = (0..header.len())
        .map(|c| {
            rows.iter()
                .filter_map(|row| row.get(c))
                .map(|cell| cell.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    if let Some(limit) = limit {
        let total = widths.iter().sum::<usize>() + GAP.len() * widths.len().saturating_sub(1);
        let mut excess = total.saturating_sub(limit);
        for &(column, floor) in narrow {
            let Some(width) = widths.get_mut(column) else {
                continue;
            };
            let cut = excess.min(width.saturating_sub(floor));
            *width -= cut;
            excess -= cut;
        }
    }
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(&widths)
                .map(|(cell, &w)| format!("{:w$}", shorten(cell, w)))
                .collect();
            cells.join(GAP).trim_end().to_owned()
        })
        .collect()
}

/// `names` in as many columns as fit in `limit`, read downwards like the
/// output of `ls`, indented; each column as wide as its longest name.
pub fn columns(names: &[String], limit: usize) -> Vec<String> {
    const INDENT: usize = 2;
    const BETWEEN: usize = 3;
    let room = limit.saturating_sub(INDENT).max(20);
    let names: Vec<String> = names.iter().map(|n| shorten(&clean(n), room)).collect();
    // The most columns whose widths, each its own, fit the room.
    let (down, widths) = (1..=names.len())
        .rev()
        .map(|across| {
            let down = names.len().div_ceil(across);
            let widths: Vec<usize> = names
                .chunks(down)
                .map(|column| column.iter().map(|n| n.chars().count()).max().unwrap_or(0))
                .collect();
            (down, widths)
        })
        .find(|(_, widths)| widths.iter().sum::<usize>() + BETWEEN * (widths.len() - 1) <= room)
        .unwrap_or((names.len(), Vec::new()));
    (0..down)
        .map(|row| {
            let cells: Vec<String> = widths
                .iter()
                .enumerate()
                .filter_map(|(column, &w)| Some(format!("{:w$}", names.get(column * down + row)?)))
                .collect();
            let line = cells.join(&" ".repeat(BETWEEN));
            format!("{:INDENT$}{}", "", line.trim_end())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(cells: &[&str]) -> Vec<String> {
        cells.iter().map(|&c| c.to_owned()).collect()
    }

    #[test]
    fn a_table_without_a_limit_is_never_cut() {
        let lines = table(
            &["TITLE", "URL"],
            &[row(&["mail", "https://example.com/a/very/long/path"])],
            &[(1, 8)],
            None,
        );
        assert_eq!(
            lines,
            ["TITLE  URL", "mail   https://example.com/a/very/long/path"]
        );
    }

    #[test]
    fn a_table_is_narrowed_to_the_limit_in_the_order_given() {
        let rows = [
            row(&["a long title here", "example.com/a/very/long/path", "x"]),
            row(&["short", "example.com", "y"]),
        ];
        // 17 + 28 + 4 and two gaps make 53; the URL gives way first.
        let lines = table(
            &["TITLE", "URL", "ALSO"],
            &rows,
            &[(1, 8), (0, 8)],
            Some(40),
        );
        assert_eq!(lines[1], "a long title here  example.com/a/…  x");
        assert!(lines.iter().all(|l| l.chars().count() <= 40));
        // Past the URL's floor, the title too.
        let lines = table(
            &["TITLE", "URL", "ALSO"],
            &rows,
            &[(1, 8), (0, 8)],
            Some(25),
        );
        assert_eq!(lines[1], "a long t…  example…  x");
        // Nothing left to narrow: left as it is, never below the floors.
        let lines = table(&["TITLE", "URL", "ALSO"], &rows, &[(1, 8), (0, 8)], Some(5));
        assert_eq!(lines[1], "a long …  example…  x");
    }

    #[test]
    fn control_characters_never_reach_the_terminal() {
        let lines = table(&["TITLE"], &[row(&["a\x1b[2Jb\nc"])], &[], None);
        assert_eq!(lines[1], "a\u{fffd}[2Jb\u{fffd}c");
        assert_eq!(columns(&["a\rb".to_owned()], 80), ["  a\u{fffd}b"]);
    }

    #[test]
    fn names_fill_columns_downwards() {
        let names: Vec<String> = ["one", "two", "three", "four", "five"]
            .map(str::to_owned)
            .to_vec();
        // Room for 22 - 2 = 20: columns of 3, 5 and 4 with gaps of 3.
        assert_eq!(
            columns(&names, 22),
            ["  one   three   five", "  two   four"]
        );
        // One long name widens its own column only.
        let mixed: Vec<String> = ["a", "b", "a much longer name", "d"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(columns(&mixed, 30), ["  a   a much longer name", "  b   d"]);
        assert_eq!(columns(&names, 0).len(), 2);
        assert_eq!(columns(&[], 80), [] as [String; 0]);
    }

    #[test]
    fn a_name_wider_than_the_terminal_is_cut() {
        let lines = columns(&["x".repeat(100)], 30);
        assert_eq!(lines[0].chars().count(), 30);
        assert!(lines[0].ends_with('…'));
    }
}
