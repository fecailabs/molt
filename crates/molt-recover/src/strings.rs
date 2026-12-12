//! Interesting strings: URLs, paths, registry keys and user-facing text.

use std::collections::BTreeSet;

use serde::Serialize;

/// Shortest run of printable characters kept.
const MIN_LEN: usize = 6;
/// Longest string kept.
const MAX_LEN: usize = 512;
/// Most strings kept per category.
const PER_CATEGORY: usize = 500;

/// Strings grouped by what they reveal about the program.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Strings {
    /// `http(s)://`, `ws(s)://` and `ftp://` URLs: services the program talks to.
    pub urls: BTreeSet<String>,
    /// Registry keys and value paths: settings to move to config files.
    pub registry: BTreeSet<String>,
    /// Windows paths and environment-variable paths: files the program uses.
    pub paths: BTreeSet<String>,
    /// `printf`-style format strings: messages and log lines.
    pub formats: BTreeSet<String>,
    /// File name patterns the program opens or saves (`*.ext`).
    pub file_types: BTreeSet<String>,
}

fn push(set: &mut BTreeSet<String>, s: &str) {
    if set.len() < PER_CATEGORY {
        set.insert(s.to_owned());
    }
}

impl Strings {
    fn classify(&mut self, s: &str) {
        let lower = s.to_ascii_lowercase();
        for scheme in ["https://", "http://", "wss://", "ws://", "ftp://"] {
            if let Some(at) = lower.find(scheme) {
                let url: String = s
                    .get(at..)
                    .unwrap_or_default()
                    .chars()
                    .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | '<' | '>'))
                    .collect();
                if url.len() > scheme.len().saturating_add(3) {
                    push(&mut self.urls, &url);
                }
                return;
            }
        }
        if lower.starts_with("hkey_")
            || lower.starts_with("software\\")
            || lower.contains("\\currentversion\\")
        {
            push(&mut self.registry, s);
        } else if (s.len() > 3 && s.as_bytes().get(1..3) == Some(b":\\"))
            || s.starts_with("%APPDATA%")
            || s.starts_with("%LOCALAPPDATA%")
            || s.starts_with("%PROGRAMFILES%")
            || s.starts_with("%USERPROFILE%")
            || s.starts_with("\\\\")
        {
            push(&mut self.paths, s);
        } else if s.starts_with("*.") && s.len() < 24 && !s.contains(' ') {
            push(&mut self.file_types, s);
        } else if s.contains('%')
            && ["%s", "%d", "%u", "%x", "%ls", "%S", "%I64"]
                .iter()
                .any(|f| s.contains(f))
            && s.chars().filter(|c| c.is_alphabetic()).count() > 3
        {
            push(&mut self.formats, s);
        }
        // Filter patterns such as "Images (*.png;*.jpg)" also name file types.
        if let Some(open) = s.find("(*.") {
            for pattern in s
                .get(open.saturating_add(1)..)
                .unwrap_or_default()
                .split([';', ')', ' '])
            {
                if pattern.starts_with("*.") && pattern.len() < 24 {
                    push(&mut self.file_types, pattern);
                }
            }
        }
    }
}

/// Scans `data` for ASCII and UTF-16LE strings and classifies them.
#[must_use]
pub fn scan(data: &[u8]) -> Strings {
    let mut out = Strings::default();
    let printable = |b: u8| (0x20..0x7f).contains(&b);

    let mut run = Vec::new();
    for &b in data {
        if printable(b) && run.len() < MAX_LEN {
            run.push(b);
        } else {
            if run.len() >= MIN_LEN {
                out.classify(&String::from_utf8_lossy(&run));
            }
            run.clear();
        }
    }

    let mut wide: Vec<u16> = Vec::new();
    for pair in data.chunks_exact(2) {
        let (lo, hi) = (
            pair.first().copied().unwrap_or(0),
            pair.get(1).copied().unwrap_or(1),
        );
        if hi == 0 && printable(lo) && wide.len() < MAX_LEN {
            wide.push(u16::from(lo));
        } else {
            if wide.len() >= MIN_LEN {
                out.classify(&String::from_utf16_lossy(&wide));
            }
            wide.clear();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::scan;

    #[test]
    fn classifies_strings() {
        let mut data =
            b"\0https://api.example.com/v1/login\0SOFTWARE\\Acme\\Editor\0garbage\x01\0".to_vec();
        for s in [
            "C:\\Program Files\\Acme\\app.ini",
            "Saved %d files to %s",
            "Images (*.png;*.jpg)",
        ] {
            data.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
            data.extend_from_slice(&[0, 0]);
        }
        let s = scan(&data);
        assert!(s.urls.contains("https://api.example.com/v1/login"));
        assert!(s.registry.contains("SOFTWARE\\Acme\\Editor"));
        assert!(s.paths.contains("C:\\Program Files\\Acme\\app.ini"));
        assert!(s.formats.contains("Saved %d files to %s"));
        assert!(s.file_types.contains("*.png"));
        assert!(s.file_types.contains("*.jpg"));
    }
}
