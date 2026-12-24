#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Mechanical admission rules for a per-locale passphrase wordlist (ADR-047(6); 04 §11.1,
§11.3; 26 §12.7). Pure functions; file and record handling is in wordlist_admission.py.

`normalize` mirrors candor-core `passphrase::normalize` for checking only. It never derives
anything from a passphrase. Python and the Rust crate can ship different Unicode versions.
"""
import unicodedata

MIN_WORDS = 2048  # 04 §11.1; candor-core MIN_WORDLIST_LEN
MIN_LEN, MAX_LEN = 3, 9  # 26 §12.7 (3), in code points after NFKC
MAX_BYTES_PER_WORD = 32  # candor-core MAX_WORD_LEN
ENTROPY_BITS = 128
PREFIX = 3
SHOW = 10

# Unicode White_Space (what Rust char::is_whitespace uses; str.isspace() differs).
WHITE_SPACE = frozenset(map(chr, (
    *range(0x09, 0x0E), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B),
    0x2028, 0x2029, 0x202F, 0x205F, 0x3000)))
SEPARATORS = WHITE_SPACE | {"-", ","} | frozenset(map(chr, range(0x2010, 0x2016)))

# Marks that are diacritics. Vowel signs of Indic scripts and Japanese voicing marks are
# not listed: they change the word, not only its accent.
_DIACRITICS = (
    (0x0300, 0x036F), (0x0591, 0x05C7), (0x064B, 0x065F), (0x0670, 0x0670), (0x06D6, 0x06ED),
    (0x1AB0, 0x1AFF), (0x1DC0, 0x1DFF), (0x20D0, 0x20FF), (0xFE20, 0xFE2F),
)
# Letters that carry a stroke or ligature and have no decomposition.
_FOLD = str.maketrans({"ø": "o", "ł": "l", "đ": "d", "ħ": "h", "ŧ": "t", "ı": "i", "æ": "ae", "œ": "oe"})
_CONFUSABLE_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK")
# Unicode Default_Ignorable_Code_Point: rendered as nothing, although some are letters or
# marks (variation selectors, Hangul fillers, combining grapheme joiner).
_INVISIBLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)


def invisible(c):
    return any(a <= ord(c) <= b for a, b in _INVISIBLE)


def normalize(text):
    """NFKC, full lowercase, every separator run to one space, ends stripped."""
    out, pending = [], False
    for c in unicodedata.normalize("NFKC", text).lower():
        if c in SEPARATORS:
            pending = True
            continue
        if pending and out:
            out.append(" ")
        pending = False
        out.append(c)
    return "".join(out)


def fold(word):
    """The key under which words that differ only by diacritics or case are equal."""
    bare = "".join(c for c in unicodedata.normalize("NFKD", word.casefold())
                   if not any(a <= ord(c) <= b for a, b in _DIACRITICS))
    return bare.translate(_FOLD)


def words_for_128_bits(n):
    """ceil(128 / log2 n), computed with integers."""
    if n < 2:
        raise ValueError("a wordlist needs at least two words")
    words, space = 0, 1
    while space < 1 << ENTROPY_BITS:
        space *= n
        words += 1
    return words


def _scripts(word):
    names = (unicodedata.name(c, "") for c in word)
    return {n.split(" ", 1)[0] for n in names} & set(_CONFUSABLE_SCRIPTS)


def word_problems(word):
    """Rule names broken by one entry."""
    out = []
    if not word:
        return ["empty entry"]
    if any(c in SEPARATORS for c in word):
        out.append("contains a separator (white space, comma or hyphen)")
    elif normalize(word) != word:
        out.append("changes under normalization")
    if any(c not in SEPARATORS and unicodedata.category(c)[0] not in "LM" for c in word):
        out.append("has a character that is not a letter or combining mark")
    if any(map(invisible, word)):
        out.append("has an invisible character")
    if len(_scripts(word)) > 1:
        out.append("mixes look-alike scripts")
    length = len(unicodedata.normalize("NFKC", word))
    if not MIN_LEN <= length <= MAX_LEN:
        out.append(f"length is not {MIN_LEN}-{MAX_LEN}")
    if len(word.encode("utf-8", "surrogatepass")) > MAX_BYTES_PER_WORD:
        out.append(f"longer than {MAX_BYTES_PER_WORD} bytes")
    return out


def _sample(items):
    shown = ", ".join(items[:SHOW])
    return shown + (f" (+{len(items) - SHOW} more)" if len(items) > SHOW else "")


def _groups(words, key):
    groups = {}
    for w in words:
        groups.setdefault(key(w), []).append(w)
    return [g for g in groups.values() if len(g) > 1]


def check(entries):
    """`entries` is a list of (line number, word). Returns (errors, warnings)."""
    errors, warnings, by_rule = [], [], {}
    for line, word in entries:
        for rule in word_problems(word):
            by_rule.setdefault(rule, []).append(f"line {line} {ascii(word)}")
    errors += [f"{rule}: {_sample(where)}" for rule, where in sorted(by_rule.items())]
    normal = [normalize(w) for _, w in entries]
    if len(entries) < MIN_WORDS:
        errors.append(f"{len(entries)} words, at least {MIN_WORDS} required")
    duplicates = _groups(normal, lambda w: w)
    if duplicates:
        errors.append(f"duplicate after normalization: {_sample([ascii(g[0]) for g in duplicates])}")
    unique = list(dict.fromkeys(normal))
    collisions = _groups(unique, fold)
    if collisions:
        errors.append("differ only by diacritics or case: "
                      + _sample(["/".join(map(ascii, g)) for g in collisions]))
    shared = _groups([w for w in unique if len(w) >= PREFIX], lambda w: w[:PREFIX])
    if shared:
        warnings.append(f"{sum(map(len, shared))} words share a {PREFIX}-letter prefix with another word "
                        f"(26 §12.7 'where feasible'): {_sample(['/'.join(map(ascii, g[:3])) for g in shared])}")
    return errors, warnings
