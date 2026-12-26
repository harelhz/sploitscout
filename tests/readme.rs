//! What the README promises has to be true.

use pwnradar::exploit::version::{Tier, Version, parse_specs, rate};
use std::process::Command;

const README: &str = include_str!("../README.md");
const MANUAL: &str = include_str!("../docs/pwnradar.1");

/// The rows of the table that starts with this heading, without the line of dashes.
fn table(heading: &str) -> Vec<Vec<&'static str>> {
    let rows = README.lines().skip_while(|line| !line.starts_with(heading)).skip(2);
    let cells = |row: &'static str| row.trim_matches('|').split(" | ").map(str::trim).collect();
    let rows: Vec<Vec<_>> = rows.take_while(|line| line.starts_with('|')).map(cells).collect();
    assert!(!rows.is_empty(), "no table {heading}");
    rows
}

#[test]
fn the_man_page_names_this_version() {
    assert!(MANUAL.starts_with(".TH PWNRADAR 1 "));
    assert!(MANUAL.contains(concat!("\"pwnradar ", env!("CARGO_PKG_VERSION"), "\"")));
}

/// Everything between backquotes.
fn code(cell: &str) -> impl Iterator<Item = &str> {
    cell.split('`').skip(1).step_by(2)
}

#[test]
fn the_version_table_is_true() {
    let ours = Version::parse("5.12.5");
    for row in table("| The exploit says") {
        for example in code(row[0]) {
            let tier = rate(ours.as_ref(), &parse_specs(example)).map(|(tier, _)| tier);
            let says = match tier {
                Some(Tier::Exact) => "the exact version",
                Some(Tier::Range) => "in the affected range",
                Some(Tier::Family) => "the same release line",
                Some(Tier::Newer) => "slightly older",
                None => "not affected",
                _ => "something else",
            };
            assert!(row[1].starts_with(says), "{example}: {says}, not {}", row[1]);
        }
    }
}

#[test]
fn the_options_are_all_there() {
    let help = Command::new(env!("CARGO_BIN_EXE_pwnradar")).arg("--help").output().unwrap();
    let help = String::from_utf8(help.stdout).unwrap();
    let words = |text: &str| -> Vec<String> {
        let words = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        words.filter(|w| w.starts_with("--") && w.len() > 2).map(String::from).collect()
    };
    let documented: Vec<String> = table("| Option").iter().flat_map(|row| words(row[0])).collect();
    for option in &documented {
        assert!(words(&help).contains(option), "{option} is not in --help");
    }
    let itself = ["--help", "--version"];
    for option in help.lines().filter(|l| l.trim_start().starts_with('-')).flat_map(words) {
        assert!(documented.contains(&option) || itself.contains(&&*option), "{option} is not in the README");
        assert!(MANUAL.contains(&option.replace('-', "\\-")), "{option} is not in the man page");
    }
}
