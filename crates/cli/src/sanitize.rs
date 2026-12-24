//! Terminal safety: file names, comm and socket names are chosen by whoever
//! runs the process, so a control character in them could forge output rows
//! or drive the terminal of the admin running openfd.

use std::borrow::Cow;

/// Escape control characters (`\n`, `\u{1b}`, ...); everything else, non-ASCII
/// included, passes through. For human output only: JSON escapes on its own
/// and CSV keeps the exact bytes.
pub fn printable(text: &str) -> Cow<'_, str> {
    if !text.contains(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_escaped() {
        assert_eq!(printable("a\x1b[31mb\nc"), "a\\u{1b}[31mb\\nc");
        assert_eq!(printable("\u{9b}2J"), "\\u{9b}2J", "C1 controls too");
    }

    #[test]
    fn ordinary_text_is_borrowed() {
        for text in ["/tmp/обычный файл.log", "C:\\x", ""] {
            assert!(matches!(printable(text), Cow::Borrowed(t) if t == text));
        }
    }
}
