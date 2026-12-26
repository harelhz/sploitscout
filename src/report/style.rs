//! Colors, widths and wrapping for the terminal.

use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

static COLOR: AtomicBool = AtomicBool::new(false);

pub const BOLD: &str = "1";
pub const DIM: &str = "2";
pub const PORT: &str = "1;36";
pub const VERSION: &str = "1;32";
pub const COMMAND: &str = "32";
pub const HOT: &str = "1;33";
pub const BAD: &str = "1;31";

/// Colors are for people: off in pipes and files, and when `NO_COLOR` is set.
pub fn init() {
    let set = |name: &str| std::env::var_os(name).is_some_and(|v| !v.is_empty());
    let dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
    let on = if set("NO_COLOR") {
        false
    } else {
        set("CLICOLOR_FORCE") || (std::io::stdout().is_terminal() && !dumb)
    };
    COLOR.store(on, Relaxed);
}

pub fn colored() -> bool {
    COLOR.load(Relaxed)
}

pub fn paint(code: &str, text: &str) -> String {
    if colored() && !text.is_empty() { format!("\x1b[{code}m{text}\x1b[0m") } else { text.to_string() }
}

/// Columns to use: the terminal's width within reason, or a fixed width in pipes and files.
pub fn width() -> usize {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    for fd in [libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        // SAFETY: TIOCGWINSZ only writes a winsize through the valid pointer it is given.
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) } == 0 && size.ws_col > 0 {
            return usize::from(size.ws_col).clamp(50, 108);
        }
    }
    96
}

/// Terminal columns a character takes: 0 for combining marks, 2 for East Asian and emoji.
fn columns(c: char) -> usize {
    match c as u32 {
        0x0300..=0x036f | 0x200b..=0x200f | 0xfe00..=0xfe0f | 0x20d0..=0x20ff => 0,
        0x1100..=0x115f
        | 0x2e80..=0xa4cf
        | 0xac00..=0xd7a3
        | 0xf900..=0xfaff
        | 0xfe30..=0xfe6f
        | 0xff00..=0xff60
        | 0xffe0..=0xffe6
        // Some of these symbols are narrow. Expecting too much width does no harm, too little does.
        | 0x2600..=0x27bf
        | 0x1f000..=0x1faff
        | 0x20000..=0x3fffd => 2,
        _ => 1,
    }
}

/// Remove color codes.
pub fn strip(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Visible width, ignoring color codes.
pub fn len(text: &str) -> usize {
    strip(text).chars().map(columns).sum()
}

/// Pad with spaces on the right to a visible width.
pub fn pad(text: &str, to: usize) -> String {
    format!("{text}{}", " ".repeat(to.saturating_sub(len(text))))
}

/// Pad with spaces on the left to a visible width.
pub fn pad_left(text: &str, to: usize) -> String {
    format!("{}{text}", " ".repeat(to.saturating_sub(len(text))))
}

/// Break plain text into lines of at most `max` columns, splitting words only when they are too long.
pub fn wrap(text: &str, max: usize) -> Vec<String> {
    let max = max.max(10);
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let mut word = word.to_string();
        while len(&word) > max {
            let mut head = String::new();
            for c in word.chars() {
                if len(&head) + columns(c) > max {
                    break;
                }
                head.push(c);
            }
            word = word[head.len()..].to_string();
            if lines.last().is_some_and(|l| l.is_empty()) {
                lines.pop();
            }
            lines.push(head);
            lines.push(String::new());
        }
        let line = lines.last_mut().expect("never empty");
        if line.is_empty() {
            line.push_str(&word);
        } else if len(line) + 1 + len(&word) <= max {
            line.push(' ');
            line.push_str(&word);
        } else {
            lines.push(word);
        }
    }
    lines.retain(|l| !l.is_empty());
    lines
}

/// Shorten to a visible width, marking the cut with "…".
pub fn fit(text: &str, max: usize) -> String {
    if len(text) <= max {
        return text.to_string();
    }
    let mut out = String::new();
    for c in strip(text).chars() {
        if len(&out) + columns(c) + 1 > max {
            break;
        }
        out.push(c);
    }
    format!("{}…", out.trim_end())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_ignore_color_and_count_wide_characters() {
        assert_eq!(len("\x1b[1;36m80\x1b[0m"), 2);
        assert_eq!(len("日本"), 4);
        assert_eq!(pad("\x1b[1mab\x1b[0m", 4), "\x1b[1mab\x1b[0m  ");
        assert_eq!(fit("hello world", 8), "hello w…");
        assert!(len(&fit("日本語日本語", 5)) <= 5);
    }

    #[test]
    fn wrapping_never_overflows_or_loses_text() {
        let text = "a bb ccc aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa dd 日本語日本語日本語日本語 e";
        let lines = wrap(text, 12);
        assert!(lines.iter().all(|l| len(l) <= 12), "{lines:?}");
        assert_eq!(lines.concat().replace(' ', ""), text.replace(' ', ""));
        assert!(wrap("", 20).is_empty());
    }
}
