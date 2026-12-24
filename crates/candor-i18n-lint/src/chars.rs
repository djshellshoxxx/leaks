// SPDX-License-Identifier: AGPL-3.0-or-later
//! Character-level checks: invisible and bidirectional characters, script mixing and
//! look-alike folding.
//!
//! The confusable table is a hand-picked subset of Unicode UTS #39 covering the letters that
//! imitate ASCII in the scripts listed here. It is not the complete UTS #39 data set.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// A writing system, as far as look-alike detection needs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Script {
    Latin,
    Greek,
    Cyrillic,
    Armenian,
    Cherokee,
    Coptic,
    Lisu,
    Other,
}

pub(crate) fn script(c: char) -> Script {
    match c {
        'A'..='Z' | 'a'..='z' | '\u{C0}'..='\u{2AF}' | '\u{1E00}'..='\u{1EFF}' => Script::Latin,
        '\u{2C60}'..='\u{2C7F}' | '\u{A720}'..='\u{A7FF}' => Script::Latin,
        '\u{370}'..='\u{3FF}' | '\u{1F00}'..='\u{1FFF}' => Script::Greek,
        '\u{400}'..='\u{52F}' | '\u{1C80}'..='\u{1C8F}' => Script::Cyrillic,
        '\u{2DE0}'..='\u{2DFF}' | '\u{A640}'..='\u{A69F}' => Script::Cyrillic,
        '\u{530}'..='\u{58F}' | '\u{FB13}'..='\u{FB17}' => Script::Armenian,
        '\u{13A0}'..='\u{13FF}' | '\u{AB70}'..='\u{ABBF}' => Script::Cherokee,
        '\u{2C80}'..='\u{2CFF}' => Script::Coptic,
        '\u{A4D0}'..='\u{A4FF}' => Script::Lisu,
        _ => Script::Other,
    }
}

/// The primary language subtag of a locale tag.
fn language(tag: &str) -> &str {
    tag.split(['-', '_']).next().unwrap_or(tag)
}

fn has_subtag(tag: &str, wanted: &str) -> bool {
    tag.split(['-', '_'])
        .skip(1)
        .any(|s| s.eq_ignore_ascii_case(wanted))
}

/// The non-Latin look-alike script this locale is written in, if any.
pub(crate) fn expected_script(tag: &str) -> Option<Script> {
    if has_subtag(tag, "Latn") {
        return None;
    }
    if has_subtag(tag, "Cyrl") {
        return Some(Script::Cyrillic);
    }
    match language(tag) {
        "ru" | "uk" | "be" | "bg" | "sr" | "mk" | "kk" | "ky" | "mn" | "tg" => {
            Some(Script::Cyrillic)
        }
        "el" => Some(Script::Greek),
        "hy" => Some(Script::Armenian),
        "chr" => Some(Script::Cherokee),
        "cop" => Some(Script::Coptic),
        _ => None,
    }
}

pub(crate) fn is_rtl(tag: &str) -> bool {
    matches!(
        language(tag),
        "ar" | "fa" | "he" | "ur" | "ps" | "yi" | "sd" | "ug" | "dv" | "ckb"
    )
}

/// Embeddings, overrides and isolates: they reorder text and are never needed in a catalog
/// (the runtime isolates placeables itself).
pub(crate) fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Directional marks (LRM, RLM, ALM): legitimate only in right-to-left text.
pub(crate) fn is_bidi_mark(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{61C}')
}

/// Characters that take no visible space, or are not assigned a meaning by a font.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{AD}' | '\u{34F}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2060}'..='\u{2065}'
            | '\u{206A}'..='\u{206F}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{E000}'..='\u{F8FF}'
            | '\u{FDD0}'..='\u{FDEF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFF}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
            | '\u{F0000}'..='\u{10FFFF}'
    ) && c != crate::render::PLACEHOLDER
}

fn joins(c: char) -> bool {
    (c.is_alphabetic() || is_combining_mark(c)) && script(c) == Script::Other && !c.is_ascii()
}

/// ZWNJ / ZWJ between letters of a joining script (Persian, Indic) and the emoji selector
/// after a symbol are ordinary text.
pub(crate) fn invisible_allowed(previous: Option<char>, c: char, next: Option<char>) -> bool {
    match c {
        '\u{200C}' | '\u{200D}' => previous.is_some_and(joins) && next.is_some_and(joins),
        '\u{FE0F}' => previous.is_some_and(|p| !p.is_alphanumeric() && !p.is_whitespace()),
        _ => false,
    }
}

/// Fullwidth, mathematical, enclosed and letter-like forms that read as ASCII letters or
/// digits but are different code points.
pub(crate) fn is_compatibility_lookalike(c: char) -> bool {
    matches!(
        c,
        '\u{2100}'..='\u{214F}'
            | '\u{2460}'..='\u{24FF}'
            | '\u{FF10}'..='\u{FF19}'
            | '\u{FF21}'..='\u{FF3A}'
            | '\u{FF41}'..='\u{FF5A}'
            | '\u{1D400}'..='\u{1D7FF}'
            | '\u{1F100}'..='\u{1F1FF}'
    ) && core::iter::once(c)
        .nfkc()
        .any(|n| n.is_ascii_alphanumeric())
        && !matches!(c, '\u{2116}' | '\u{2122}')
}

/// The ASCII character `c` imitates, or `c` itself.
pub(crate) fn skeleton(c: char) -> char {
    match c {
        // Cyrillic
        'а' => 'a',
        'в' => 'b',
        'г' => 'r',
        'е' => 'e',
        'к' => 'k',
        'м' => 'm',
        'н' => 'h',
        'о' => 'o',
        'р' => 'p',
        'с' => 'c',
        'т' => 't',
        'у' => 'y',
        'х' => 'x',
        'ѕ' => 's',
        'і' => 'i',
        'ј' => 'j',
        'һ' => 'h',
        'ԁ' => 'd',
        'ԛ' => 'q',
        'ԝ' => 'w',
        'ӏ' => 'l',
        'А' => 'A',
        'В' => 'B',
        'Е' => 'E',
        'К' => 'K',
        'М' => 'M',
        'Н' => 'H',
        'О' => 'O',
        'Р' => 'P',
        'С' => 'C',
        'Т' => 'T',
        'У' => 'Y',
        'Х' => 'X',
        'Ѕ' => 'S',
        'І' => 'I',
        'Ј' => 'J',
        // Greek
        'α' => 'a',
        'ε' => 'e',
        'ι' => 'i',
        'κ' => 'k',
        'ν' => 'v',
        'ο' => 'o',
        'ρ' => 'p',
        'υ' => 'u',
        'χ' => 'x',
        'Α' => 'A',
        'Β' => 'B',
        'Ε' => 'E',
        'Ζ' => 'Z',
        'Η' => 'H',
        'Ι' => 'I',
        'Κ' => 'K',
        'Μ' => 'M',
        'Ν' => 'N',
        'Ο' => 'O',
        'Ρ' => 'P',
        'Τ' => 'T',
        'Υ' => 'Y',
        'Χ' => 'X',
        // Armenian
        'օ' => 'o',
        'ո' => 'n',
        'ս' => 'u',
        'հ' => 'h',
        'ց' => 'g',
        'զ' => 'q',
        // Latin look-alikes
        'ɑ' => 'a',
        'ɡ' => 'g',
        'ı' => 'i',
        'ǀ' => 'l',
        // Punctuation used inside addresses
        '\u{A4F8}' | '\u{701}' | '\u{702}' => '.',
        '\u{2044}' | '\u{2215}' | '\u{2571}' => '/',
        '\u{2D0}' | '\u{5C3}' | '\u{2236}' | '\u{A789}' => ':',
        other => other,
    }
}

/// Value of a decimal digit of the common scripts (ASCII after NFKC).
pub(crate) fn digit(c: char) -> Option<char> {
    const ZEROS: [u32; 14] = [
        0x30, 0x660, 0x6F0, 0x7C0, 0x966, 0x9E6, 0xA66, 0xAE6, 0xB66, 0xBE6, 0xC66, 0xCE6, 0xE50,
        0xED0,
    ];
    let v = u32::from(c);
    ZEROS.iter().find_map(|z| {
        v.checked_sub(*z)
            .filter(|d| *d < 10)
            .and_then(|d| char::from_digit(d, 10))
    })
}

/// One character of folded text and the byte range of the source text it came from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Folded {
    /// Look-alike folded character.
    pub c: char,
    /// The same character after NFKC only.
    pub n: char,
    pub start: usize,
    pub end: usize,
}

/// NFKC, invisible characters removed, look-alikes and foreign digits mapped to ASCII, and
/// defanged forms (`[.]`, `(at)`, `hxxp`) restored.
pub(crate) fn fold(raw: &str) -> Vec<Folded> {
    let mut out = Vec::new();
    for (start, ch) in raw.char_indices() {
        if is_invisible(ch) || is_bidi_control(ch) || is_bidi_mark(ch) {
            continue;
        }
        let end = start.saturating_add(ch.len_utf8());
        for n in core::iter::once(ch).nfkc() {
            let c = digit(n).unwrap_or_else(|| skeleton(n));
            out.push(Folded { c, n, start, end });
        }
    }
    fold_full_stops(&mut out);
    let mut out = refang(&out);
    fold_hxxp(&mut out);
    out
}

/// The ideographic full stop separates domain labels only between ASCII characters; in
/// Chinese or Japanese prose it stays a full stop.
fn fold_full_stops(text: &mut [Folded]) {
    let ascii_alnum = |f: Option<&Folded>| f.is_some_and(|f| f.c.is_ascii_alphanumeric());
    for i in 0..text.len() {
        let before = i.checked_sub(1).and_then(|p| text.get(p));
        let after = text.get(i.saturating_add(1));
        let between = ascii_alnum(before) && ascii_alnum(after);
        if let Some(f) = text.get_mut(i)
            && f.c == '。'
            && between
        {
            f.c = '.';
        }
    }
}

const DEFANGED: [(&str, char); 8] = [
    ("[.]", '.'),
    ("(.)", '.'),
    ("{.}", '.'),
    ("[dot]", '.'),
    ("(dot)", '.'),
    ("[at]", '@'),
    ("(at)", '@'),
    ("[@]", '@'),
];

fn refang(text: &[Folded]) -> Vec<Folded> {
    let mut out: Vec<Folded> = Vec::with_capacity(text.len());
    let mut i = 0usize;
    'outer: while let Some(first) = text.get(i) {
        if matches!(first.c, '[' | '(' | '{') {
            for (pattern, replacement) in DEFANGED {
                let len = pattern.len();
                let matches = text.get(i..i.saturating_add(len)).is_some_and(|window| {
                    window
                        .iter()
                        .zip(pattern.chars())
                        .all(|(f, p)| f.c.to_ascii_lowercase() == p)
                });
                if matches {
                    let last = text.get(i.saturating_add(len).saturating_sub(1));
                    let mut joined = *first;
                    joined.c = replacement;
                    joined.n = replacement;
                    joined.end = last.map_or(first.end, |f| f.end);
                    // `example (dot) com`: drop the surrounding spaces.
                    if out.last().is_some_and(|f| f.c == ' ') {
                        out.pop();
                    }
                    out.push(joined);
                    i = i.saturating_add(len);
                    if text.get(i).is_some_and(|f| f.c == ' ') {
                        i = i.saturating_add(1);
                    }
                    continue 'outer;
                }
            }
        }
        out.push(*first);
        i = i.saturating_add(1);
    }
    out
}

fn fold_hxxp(text: &mut [Folded]) {
    for i in 0..text.len() {
        let is_hxxp = text.get(i..i.saturating_add(4)).is_some_and(|w| {
            w.iter()
                .zip("hxxp".chars())
                .all(|(f, p)| f.c.to_ascii_lowercase() == p)
        });
        if is_hxxp {
            for k in [1usize, 2] {
                if let Some(f) = text.get_mut(i.saturating_add(k)) {
                    f.c = 't';
                }
            }
        }
    }
}
