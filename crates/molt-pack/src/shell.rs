//! Quoting for generated POSIX shell scripts and desktop entries.

/// Quotes `s` as a single POSIX shell word.
#[must_use]
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len().saturating_add(2));
    out.push('\'');
    for c in s.chars() {
        if c == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// Escapes text for an unquoted here-document: `\`, `$` and backticks.
#[must_use]
pub fn heredoc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Makes text safe for a desktop entry value: no control characters, and
/// backslashes escaped per the Desktop Entry Specification.
#[must_use]
pub fn desktop_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::{desktop_value, heredoc, quote};

    #[test]
    fn quotes_words() {
        assert_eq!(quote("plain"), "'plain'");
        assert_eq!(quote("it's"), "'it'\\''s'");
        assert_eq!(quote("$HOME `id`"), "'$HOME `id`'");
        assert_eq!(quote(""), "''");
    }

    #[test]
    fn escapes_heredoc() {
        assert_eq!(heredoc("a$b`c`\\d"), "a\\$b\\`c\\`\\\\d");
    }

    #[test]
    fn cleans_desktop_values() {
        assert_eq!(desktop_value("Name\nExec=evil"), "Name Exec=evil");
        assert_eq!(desktop_value(r"C:\x"), r"C:\\x");
    }
}
