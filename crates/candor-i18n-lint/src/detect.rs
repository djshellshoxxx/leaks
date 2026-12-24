// SPDX-License-Identifier: AGPL-3.0-or-later
//! Finds contact points and markup in a rendered string.
//!
//! Detection runs on the folded form ([`crate::chars::fold`]); each hit reports the exact
//! source substring, so that "also in the English string" means byte-for-byte equal.

use std::collections::BTreeSet;

use unicode_normalization::char::is_combining_mark;

use crate::chars::{Folded, Script, fold, script};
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

/// Extensions of example file names (`file-01.pdf`) that are not top-level domains.
const FILE_EXTENSIONS: [&str; 18] = [
    "csv", "doc", "docx", "gif", "heic", "jpeg", "jpg", "odp", "ods", "odt", "pdf", "png", "ppt",
    "pptx", "rtf", "txt", "xls", "xlsx",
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
    ipv4(&text, &mut out);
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

/// Bare domain names and onion addresses.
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
    // A v3 onion name without its suffix, also with other letters glued to it.
    let base32 = |f: &Folded| matches!(f.c.to_ascii_lowercase(), 'a'..='z' | '2'..='7');
    if labels
        .iter()
        .any(|l| l.split(|f| !base32(f)).any(|run| run.len() == 56))
    {
        out.insert((Kind::Onion, t.source(from, to)));
        return;
    }
    // Start of each label in folded positions.
    let mut starts = Vec::with_capacity(labels.len());
    let mut at = from;
    for l in &labels {
        starts.push(at);
        at = at.saturating_add(l.len()).saturating_add(1);
    }
    // Empty labels (`..`) separate groups. In each group the last label that starts with a
    // top-level domain ends the address: what is glued or appended after it hides nothing.
    let mut end = labels.len();
    while end > 0 {
        let group = labels.get(..end).unwrap_or_default();
        let first = group
            .iter()
            .rposition(|l| l.is_empty())
            .map_or(0, |i| i.saturating_add(1));
        // Looked up once per group, so that a token of many labels stays linear.
        let from = starts.get(first).copied().unwrap_or(from);
        let foreign_at = t
            .chars
            .get(from..to)
            .and_then(|g| g.iter().position(|f| !f.c.is_ascii() && f.c != PLACEHOLDER))
            .map(|p| from.saturating_add(p));
        for k in (first.saturating_add(1)..end).rev() {
            if domain(t, to, foreign_at, &labels, &starts, first, k, out) {
                break;
            }
        }
        end = first.saturating_sub(1);
    }
}

/// Records the address `labels[first..=last]` if `labels[last]` starts with a top-level
/// domain. `token_end` is the end of the whole token, `foreign_at` the first position of
/// the group that is not ASCII.
#[allow(clippy::too_many_arguments, reason = "one caller, one scan state")]
fn domain(
    t: &Text<'_>,
    token_end: usize,
    foreign_at: Option<usize>,
    labels: &[&[Folded]],
    starts: &[usize],
    first: usize,
    last: usize,
    out: &mut Artifacts,
) -> bool {
    let (Some(tld), Some(previous), Some(&from), Some(&tld_start)) = (
        labels.get(last),
        last.checked_sub(1).and_then(|i| labels.get(i)),
        starts.get(first),
        starts.get(last),
    ) else {
        return false;
    };
    if !previous
        .iter()
        .any(|f| f.c.is_alphanumeric() || f.c == PLACEHOLDER)
    {
        return false;
    }
    let foreign_name = foreign_at.is_some_and(|p| p < tld_start);
    let Some(len) = tld_len(foreign_name, tld) else {
        return false;
    };
    let tld_text: String = tld
        .iter()
        .take(len)
        .map(|f| f.c.to_ascii_lowercase())
        .collect();
    let cut = tld_start.saturating_add(len);
    // A port, path, query or fragment belongs to the address, also behind glued characters.
    let path = |at: usize| match t.at(at) {
        Some('/' | '?' | '#') => true,
        Some(':') => t
            .at(at.saturating_add(1))
            .is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    };
    let address_end = if path(cut) {
        Some(t.address_end(cut))
    } else if path(token_end) {
        Some(t.address_end(token_end))
    } else {
        None
    };
    let file_name = last == first.saturating_add(1)
        && address_end.is_none()
        && FILE_EXTENSIONS.contains(&tld_text.as_str());
    if file_name {
        return false;
    }
    let kind = if tld_text == "onion" {
        Kind::Onion
    } else {
        Kind::Url
    };
    out.insert((kind, t.source(from, address_end.unwrap_or(cut))));
    true
}

/// How many leading characters of the label `tld` form a top-level domain. `foreign_name`
/// says that what precedes it in the address is not all ASCII.
fn tld_len(foreign_name: bool, tld: &[Folded]) -> Option<usize> {
    let lower = |c: char| c.to_lowercase().next().unwrap_or(c);
    // Punycode.
    let punycode = tld.len() > 4
        && tld
            .iter()
            .zip("xn--".chars())
            .all(|(f, p)| f.c.to_ascii_lowercase() == p);
    if punycode {
        return Some(
            tld.iter()
                .take_while(|f| f.c.is_ascii_alphanumeric() || f.c == '-')
                .count(),
        );
    }
    // A TLD in its own script, unless the word goes on in that script.
    for idn in IDN_TLDS {
        let n = idn.chars().count();
        let Some(head) = tld.get(..n) else {
            continue;
        };
        if !head.iter().map(|f| lower(f.n)).eq(idn.chars()) {
            continue;
        }
        let block = |c: char| u32::from(c) >> 8;
        let goes_on = match (head.last(), tld.get(n)) {
            (Some(l), Some(next)) => next.n.is_alphabetic() && block(next.n) == block(l.n),
            _ => false,
        };
        if !goes_on {
            return Some(n);
        }
    }
    let len = tld.iter().take_while(|f| f.c.is_ascii_alphabetic()).count();
    if len < 2 {
        return None;
    }
    let head = tld.get(..len)?;
    // A TLD that only looks ASCII (e.g. Cyrillic letters) counts only if the whole address
    // does: otherwise a missing space in Cyrillic or Greek prose would read as a domain.
    let disguised: BTreeSet<Script> = head
        .iter()
        .filter(|f| f.c != f.n)
        .map(|f| script(f.n))
        .collect();
    if !disguised.is_empty() {
        let word_goes_on = tld.get(len).is_some_and(|f| {
            let s = script(f.n);
            s != Script::Other && disguised.contains(&s)
        });
        if word_goes_on || foreign_name {
            return None;
        }
    }
    Some(len)
}

/// Dotted IPv4 addresses, whatever letters touch them.
fn ipv4(t: &Text<'_>, out: &mut Artifacts) {
    let part = |c: char| c.is_ascii_digit() || c == '.';
    let mut i = 0usize;
    while i < t.chars.len() {
        if !t.at(i).is_some_and(part) {
            i = i.saturating_add(1);
            continue;
        }
        let end = t.run_end(i, part);
        let run = t.chars.get(i..end).unwrap_or_default();
        let labels: Vec<&[Folded]> = run.split(|f| f.c == '.').collect();
        let mut at = i;
        let mut group = Vec::new();
        // The trailing empty label closes the last group.
        for label in labels.iter().copied().chain(std::iter::once(&[][..])) {
            if label.is_empty() {
                if let [(from, _), _, _, (_, to)] = group[..]
                    && group
                        .iter()
                        .all(|(a, b): &(usize, usize)| b.saturating_sub(*a) <= 3)
                {
                    let to = match t.at(to) {
                        Some('/' | '?' | '#' | ':') => t.address_end(to),
                        _ => to,
                    };
                    out.insert((Kind::Url, t.source(from, to)));
                }
                group.clear();
            } else {
                group.push((at, at.saturating_add(label.len())));
            }
            at = at.saturating_add(label.len()).saturating_add(1);
        }
        i = end.max(i.saturating_add(1));
    }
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

/// `,` or an apostrophe between groups of exactly three digits, as in `7,776`.
fn thousands(t: &Text<'_>, at: usize) -> bool {
    let digit = |i: usize| t.at(i).is_some_and(|c| c.is_ascii_digit());
    let step = |n: usize| at.saturating_add(n);
    matches!(t.at(at), Some(',' | '\'' | '’'))
        && t.before(at).is_some_and(|c| c.is_ascii_digit())
        && digit(step(1))
        && digit(step(2))
        && digit(step(3))
        && !digit(step(4))
}

/// Phone numbers (at least seven digits, or `+` and five) and other numbers of two or more.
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
            } else if !thousands(t, end)
                && (!number_separator(c) || end.saturating_sub(last_digit_end) > 2)
            {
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
        } else if count >= 2 {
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
