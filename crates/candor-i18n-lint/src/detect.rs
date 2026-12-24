// SPDX-License-Identifier: AGPL-3.0-or-later
//! Finds contact points and markup in a rendered string.
//!
//! Detection runs on the folded form ([`crate::chars::fold`]); each hit reports the exact
//! source substring, so that "also in the English string" means byte-for-byte equal.

use std::collections::BTreeSet;

use unicode_normalization::char::is_combining_mark;

use crate::chars::{Folded, fold};
use crate::render::PLACEHOLDER;

/// What was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Kind {
    Url,
    Onion,
    Email,
    Handle,
    Phone,
    Html,
    Number,
}

impl Kind {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Kind::Url => "added-url",
            Kind::Onion => "added-onion",
            Kind::Email => "added-email",
            Kind::Handle => "added-handle",
            Kind::Phone => "added-phone",
            Kind::Html => "added-html",
            Kind::Number => "added-number",
        }
    }
}

/// `(kind, exact source substring)`; numbers are recorded by their digits.
pub(crate) type Artifacts = BTreeSet<(Kind, String)>;

/// Internationalized top-level domains written in their own script.
const IDN_TLDS: [&str; 22] = [
    "рф",
    "рус",
    "укр",
    "бел",
    "қаз",
    "срб",
    "мкд",
    "бг",
    "онлайн",
    "сайт",
    "中国",
    "中國",
    "香港",
    "台灣",
    "台湾",
    "公司",
    "한국",
    "ไทย",
    "भारत",
    "السعودية",
    "مصر",
    "ایران",
];

/// Schemes that act without `//`.
const BARE_SCHEMES: [&str; 14] = [
    "mailto",
    "tel",
    "sms",
    "data",
    "javascript",
    "vbscript",
    "file",
    "magnet",
    "xmpp",
    "tg",
    "signal",
    "whatsapp",
    "http",
    "https",
];

const TRAILING: &str = ".,;:!?)]}\"'»”“’。、";

/// Scripts written without spaces or with attached particles: a change between one of these
/// and other letters ends a name, so `evil.comを` still contains `evil.com`.
fn continua(c: char) -> bool {
    matches!(
        c,
        '\u{E00}'..='\u{EFF}'
            | '\u{1000}'..='\u{109F}'
            | '\u{1100}'..='\u{11FF}'
            | '\u{1780}'..='\u{17FF}'
            | '\u{3005}'..='\u{30FF}'
            | '\u{3130}'..='\u{318F}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7AF}'
            | '\u{F900}'..='\u{FAFF}'
    )
}

struct Text<'a> {
    raw: &'a str,
    chars: Vec<Folded>,
}

impl Text<'_> {
    fn at(&self, i: usize) -> Option<char> {
        self.chars.get(i).map(|f| f.c)
    }

    fn before(&self, i: usize) -> Option<char> {
        i.checked_sub(1).and_then(|p| self.at(p))
    }

    /// Source text of folded positions `from..to`.
    fn source(&self, from: usize, to: usize) -> String {
        let start = self.chars.get(from).map(|f| f.start);
        let end = to
            .checked_sub(1)
            .and_then(|i| self.chars.get(i))
            .map(|f| f.end);
        match (start, end) {
            (Some(s), Some(e)) => self.raw.get(s..e).unwrap_or_default().to_owned(),
            _ => String::new(),
        }
    }

    /// End of the longest run from `i` whose characters satisfy `pred`.
    fn run_end(&self, i: usize, pred: impl Fn(char) -> bool) -> usize {
        let mut j = i;
        while self.at(j).is_some_and(&pred) {
            j = j.saturating_add(1);
        }
        j
    }

    /// End of the name starting at `i`: labels and dots, cut where a continua script meets
    /// another one.
    fn name_end(&self, i: usize) -> usize {
        let letter = |c: char| c.is_alphanumeric();
        let mut j = i;
        while let Some(c) = self.at(j) {
            if !(label_char(c) || c == '.') {
                break;
            }
            if j > i
                && self
                    .before(j)
                    .is_some_and(|p| letter(p) && letter(c) && continua(p) != continua(c))
            {
                break;
            }
            j = j.saturating_add(1);
        }
        j
    }

    /// End of an address that continues at `i`: up to white space, without the sentence
    /// punctuation that follows it.
    fn address_end(&self, i: usize) -> usize {
        let mut to = self.run_end(i, not_space);
        while to > i && self.before(to).is_some_and(|c| TRAILING.contains(c)) {
            to = to.saturating_sub(1);
        }
        to
    }

    fn run_start(&self, i: usize, pred: impl Fn(char) -> bool) -> usize {
        let mut j = i;
        while self.before(j).is_some_and(&pred) {
            j = j.saturating_sub(1);
        }
        j
    }
}

/// All artifacts of `raw`.
pub(crate) fn artifacts(raw: &str) -> Artifacts {
    let text = Text {
        raw,
        chars: fold(raw),
    };
    let mut out = Artifacts::new();
    urls(&text, &mut out);
    domains(&text, &mut out);
    mail(&text, &mut out);
    numbers(&text, &mut out);
    markup(&text, &mut out);
    out
}

fn not_space(c: char) -> bool {
    !c.is_whitespace()
}

fn urls(t: &Text<'_>, out: &mut Artifacts) {
    // A second `:` inside an address already found is part of it (and keeps this linear).
    let mut covered = 0usize;
    for i in 0..t.chars.len() {
        if i < covered || t.at(i) != Some(':') {
            continue;
        }
        let from = t.run_start(i, |c| c.is_ascii_alphanumeric() || "+.-".contains(c));
        let scheme: String = t
            .chars
            .get(from..i)
            .unwrap_or_default()
            .iter()
            .map(|f| f.c.to_ascii_lowercase())
            .collect();
        let next = t.at(i.saturating_add(1));
        let slashes = next == Some('/') && t.at(i.saturating_add(2)) == Some('/');
        let bare =
            BARE_SCHEMES.contains(&scheme.as_str()) && next.is_some_and(|c| !c.is_whitespace());
        if slashes || bare {
            let to = t.address_end(i);
            out.insert((Kind::Url, t.source(from, to)));
            covered = to;
        }
    }
}

fn label_char(c: char) -> bool {
    c.is_alphanumeric() || c == '-' || c == '_' || c == PLACEHOLDER || is_combining_mark(c)
}

/// Bare domain names, onion addresses and IPv4 addresses.
fn domains(t: &Text<'_>, out: &mut Artifacts) {
    let mut i = 0usize;
    while i < t.chars.len() {
        if !t.at(i).is_some_and(|c| label_char(c) || c == '.') {
            i = i.saturating_add(1);
            continue;
        }
        let end = t.name_end(i);
        let mut from = i;
        let mut to = end;
        while from < to && matches!(t.at(from), Some('.' | '-')) {
            from = from.saturating_add(1);
        }
        while to > from && matches!(t.before(to), Some('.' | '-')) {
            to = to.saturating_sub(1);
        }
        classify_token(t, from, to, out);
        i = end.max(i.saturating_add(1));
    }
}

fn classify_token(t: &Text<'_>, from: usize, to: usize, out: &mut Artifacts) {
    let chars = t.chars.get(from..to).unwrap_or_default();
    let labels: Vec<&[Folded]> = chars.split(|f| f.c == '.').collect();
    let lower = |l: &[Folded]| -> String { l.iter().map(|f| f.c.to_ascii_lowercase()).collect() };
    // A v3 onion name without its suffix.
    if labels.iter().any(|l| {
        l.len() == 56
            && l.iter()
                .all(|f| matches!(f.c.to_ascii_lowercase(), 'a'..='z' | '2'..='7'))
    }) {
        out.insert((Kind::Onion, t.source(from, to)));
        return;
    }
    let Some((tld, rest)) = labels.split_last() else {
        return;
    };
    if rest.is_empty() || labels.iter().any(|l| l.is_empty()) {
        return;
    }
    if labels.len() == 4
        && labels
            .iter()
            .all(|l| l.len() <= 3 && l.iter().all(|f| f.c.is_ascii_digit()))
    {
        out.insert((Kind::Url, t.source(from, to)));
        return;
    }
    let named = rest.last().is_some_and(|l| {
        l.iter()
            .any(|f| f.c.is_alphanumeric() || f.c == PLACEHOLDER)
    });
    if !named {
        return;
    }
    let tld_ascii = lower(tld);
    let tld_nfkc: String = tld.iter().flat_map(|f| f.n.to_lowercase()).collect();
    let ascii_tld = tld.len() >= 2 && tld.iter().all(|f| f.c.is_ascii_alphabetic());
    // A TLD that only looks ASCII (e.g. Cyrillic letters) counts only if the whole token
    // does: otherwise a missing space in Cyrillic or Greek prose would read as a domain.
    let disguised = tld.iter().any(|f| f.c != f.n)
        && chars.iter().any(|f| !f.c.is_ascii() && f.c != PLACEHOLDER);
    let is_domain = (ascii_tld && !disguised)
        || tld_ascii.starts_with("xn--")
        || IDN_TLDS.contains(&tld_nfkc.as_str());
    if !is_domain {
        return;
    }
    let kind = if tld_ascii == "onion" {
        Kind::Onion
    } else {
        Kind::Url
    };
    // A port, path, query or fragment belongs to the address.
    let next = t.at(to);
    let port = next == Some(':')
        && t.at(to.saturating_add(1))
            .is_some_and(|c| c.is_ascii_digit());
    let to = if port || matches!(next, Some('/' | '?' | '#')) {
        t.address_end(to)
    } else {
        to
    };
    out.insert((kind, t.source(from, to)));
}

/// `name@domain` addresses and `@name` handles.
fn mail(t: &Text<'_>, out: &mut Artifacts) {
    for i in 0..t.chars.len() {
        if t.at(i) != Some('@') {
            continue;
        }
        let from = t.run_start(i, |c| (label_char(c) && !continua(c)) || "._%+".contains(c));
        let mut to = t.name_end(i.saturating_add(1));
        while to > i.saturating_add(1) && t.before(to) == Some('.') {
            to = to.saturating_sub(1);
        }
        let domain = t.chars.get(i.saturating_add(1)..to).unwrap_or_default();
        if domain.is_empty() {
            // `user@` or a lone `@`: still an addressing sign.
            out.insert((Kind::Handle, t.source(from, to)));
        } else if from < i && domain.iter().any(|f| f.c == '.') {
            out.insert((Kind::Email, t.source(from, to)));
        } else {
            out.insert((Kind::Handle, t.source(from, to)));
        }
    }
}

fn number_separator(c: char) -> bool {
    c.is_whitespace() || "-.()/·‐‑‒–—−".contains(c)
}

/// Phone numbers (at least seven digits, or `+` and five) and other numbers.
fn numbers(t: &Text<'_>, out: &mut Artifacts) {
    let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    let mut i = 0usize;
    while i < t.chars.len() {
        if !digit(t.at(i)) {
            i = i.saturating_add(1);
            continue;
        }
        let mut end = i;
        let mut last_digit_end = i;
        let mut count = 0usize;
        while let Some(c) = t.at(end) {
            if c.is_ascii_digit() {
                count = count.saturating_add(1);
                last_digit_end = end.saturating_add(1);
            } else if !number_separator(c) || end.saturating_sub(last_digit_end) > 2 {
                break;
            }
            end = end.saturating_add(1);
        }
        let mut from = i;
        while matches!(t.before(from), Some('(' | ' ')) {
            from = from.saturating_sub(1);
        }
        let plus = t.before(from) == Some('+');
        let from = if plus { from.saturating_sub(1) } else { i };
        if count >= 7 || (plus && count >= 5) {
            out.insert((Kind::Phone, t.source(from, last_digit_end)));
        } else if count >= 3 {
            // By value, so a year written in local digits matches the English one.
            let value = t
                .chars
                .get(i..last_digit_end)
                .unwrap_or_default()
                .iter()
                .filter(|f| f.c.is_ascii_digit())
                .map(|f| f.c)
                .collect();
            out.insert((Kind::Number, value));
        }
        i = end.max(i.saturating_add(1));
    }
}

/// HTML tags and character references.
fn markup(t: &Text<'_>, out: &mut Artifacts) {
    let mut covered = 0usize;
    for i in 0..t.chars.len() {
        let next = t.at(i.saturating_add(1));
        match t.at(i) {
            Some('<')
                if i >= covered
                    && next.is_some_and(|c| c.is_ascii_alphabetic() || "/!?".contains(c)) =>
            {
                let close = t.run_end(i, |c| c != '>');
                let to = close.saturating_add(1).min(t.chars.len());
                out.insert((Kind::Html, t.source(i, to)));
                covered = to;
            }
            Some('&') => {
                let end = t.run_end(i.saturating_add(1), |c| {
                    c.is_ascii_alphanumeric() || c == '#'
                });
                if end > i.saturating_add(1) && t.at(end) == Some(';') {
                    out.insert((Kind::Html, t.source(i, end.saturating_add(1))));
                }
            }
            _ => {}
        }
    }
}
