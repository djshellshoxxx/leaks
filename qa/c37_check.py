#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static check of a C-37 information site (16 §11.3, 17 §4.11, 05 §7, META-024, NET-025).

Usage: python3 qa/c37_check.py DIR [--template]
  --template  the shipped template: placeholders allowed, invented addresses refused.
  default     a site about to be published: no placeholder may remain.

Exit codes: 0 pass, 1 violations, 2 could not check.

Pages and stylesheets must use a small strict subset of HTML and CSS: anything that a browser
could read differently from this program is an error, not something to interpret.

It reads files only. It does not render (so it is not the 320x568 first-viewport snapshot of
SOPS-055), does not see the web server's headers or logs, and does not verify the signature
of the onion address statement.
"""
import argparse
import json
import pathlib
import re
import sys
import unicodedata

sys.path.append(str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
from lint_io import CannotCheck, read, walk  # noqa: E402

TEXT = {".html", ".css", ".txt", ".json"}
TAGS = frozenset("a body br code details div em h1 h2 h3 head header html li link main meta nav ol p "
                 "section strong summary title ul img".split())
ATTRS = frozenset("alt charset content href http-equiv id lang name rel src".split())
VOID = {"br", "img", "link", "meta"}
HEAD_TAGS = {"meta", "title", "link"}
WARNING_TAGS = {"p", "strong", "em"}  # nothing that can collapse, move or replace the warning
META_NAMES = {"referrer": "no-referrer", "viewport": "width=device-width, initial-scale=1"}
EQUIV = {"content-security-policy", "onion-location"}
CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'"
STOP = "If you are on a work device or work network, stop here"
FIRST = "Find this site's address without using a work device or work network"  # GC-43
# The whole warning is fixed: text added before or after the two sentences could undo them.
WARNING = (
    "If you are on a work device or work network, stop here. Don't use a work computer, a work "
    "phone or a work network for anything about a report. Find this site's address without "
    'using a work device or work network. If you saw the address on a poster, card or intranet '
    'page, write it down and type it into Tor Browser later, at home. Don\'t click a "speak up" '
    'or "report a concern" link on a work computer: visiting that page from work can be '
    'recorded, and that record can be compared with when a report arrives.'
)
ONION = re.compile(r"[a-z2-7]{56}\.onion")
ONION_URL = re.compile(r"http://([a-z2-7]{56}\.onion)/[A-Za-z0-9._/-]*")
# The look-behind gives one start per run of name characters, so matching stays linear.
ONION_MENTION = re.compile(r"(?i)(?<![a-z0-9._-])[a-z0-9._-]*[a-z0-9_-]\.onion(?![a-z0-9-])")
# A whole address however white space or elements split it: a page's text is also searched with
# no break added for any tag.
# No look-around, because the neighbouring words are joined to it there.
SPLIT_ONION = re.compile(r"(?i)[a-z2-7]{56}\s*\.\s*o\s*n\s*i\s*o\s*n")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PLACEHOLDER = re.compile(r"TODO|(?i:\btodo(?![a-z]))")
# No scheme, no "//" at the start, no backslash, space or control character: always this site.
LOCAL = re.compile(r"(?!//)[A-Za-z0-9._/#-]*")
OFFICIAL = re.compile(r"https://(?:www\.torproject\.org|tails\.net)/[A-Za-z0-9._/#-]*")
# HTML: the only forms accepted. CDATA, "<!x", "<?", "</ x" and "<!-->" match none of them.
TOKEN = re.compile(
    r"(?P<comment><!--(?!-?>)(?:(?!--)[\s\S])*-->)"
    r"|<(?P<tag>[a-z][a-z0-9]*)(?P<attrs>(?:[ \t\r\n]+[a-z][a-z-]*(?:=\"[^\"<>]*\")?)*)"
    r"[ \t\r\n]*(?P<slash>/?)>"
    r"|</(?P<end>[a-z][a-z0-9]*)[ \t\r\n]*>"
    r"|(?P<text>[^<]+)")
ATTR = re.compile(r"([a-z][a-z-]*)(?:=\"([^\"]*)\")?")
DOCTYPE = "<!DOCTYPE html>"
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ufffd]")
BAD_AMP = re.compile(r"&(?!(?:amp|lt|gt|quot|#39);)")
SPACE = " \t\r\n"
INLINE = {"a", "code", "em", "strong"}  # all other elements separate the words around them
# The template's warning has three. An empty or extra element takes room under a stylesheet.
MAX_WARNING_ELEMENTS = 4
# Allow-list of properties and values: nothing else, so nothing can hide or move the warning.
_EM = r"(?:0|(?:0?\.\d{1,2}|1(?:\.0{1,2})?)em)"  # at most 1em
CSS_VALUES = {
    "font-family": re.compile(r"sans-serif|serif|monospace"),
    "line-height": re.compile(r"1(?:\.\d{1,2})?|2(?:\.0{1,2})?"),
    "max-width": re.compile(r"(?:[2-7]\d|80)em"),
    "padding": re.compile(rf"{_EM}(?:[ \t\r\n]+{_EM}){{0,3}}"),
    "border": re.compile(r"(?:0?\.[1-4]\d?|0?\.5)em solid"),
}
STYLESHEET = "style.css"
STATEMENT = ".well-known/candor/onion-address.json"
SIGNATURE = STATEMENT + ".sig"
PUBLISH_FILES = (".well-known/security.txt", STATEMENT, SIGNATURE)
# Binary files allowed at all: PNG images and the one detached signature. C-37 hosts no downloads.
MAX_PNG, MAX_SIG = 256 * 1024, 64 * 1024
EXECUTABLE = (b"PK\x03\x04", b"\x7fELF", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa", b"\xce\xfa\xed\xfe",
              b"\xcf\xfa\xed\xfe", b"\x1f\x8b", b"!<arch>", b"xar!", b"MSCF", b"\xd0\xcf\x11\xe0")
ZIP_END = b"PK\x05\x06"  # an APK or ZIP appended or wrapped inside another file


class Page:
    def __init__(self, text):
        self.errors, self.equiv, self.warning, self.visible = [], {}, [], []
        self.unbroken, self.with_alt = [], []  # the text alone, and with each image's alt in it
        self.stack = []  # open elements; strict nesting, so the warning's end is unambiguous
        self.seen = set()  # html, head, body
        self.seen_first = False
        self.depth = 0  # length of the stack at which the first warning was opened, or 0
        self.charset = None
        self.warning_marks = []  # len(self.warning) at each open element inside the warning
        self.warning_elements = 0
        self.parse(text)

    def parse(self, text):
        if CONTROL.search(text):
            self.errors.append("control character in the page")
        if BAD_AMP.search(text):
            self.errors.append("only the entities &amp; &lt; &gt; &quot; &#39; are allowed")
        if not text.startswith(DOCTYPE):
            self.errors.append(f"the page does not start with {DOCTYPE}")
        pos = len(DOCTYPE) if text.startswith(DOCTYPE) else 0
        while pos < len(text):
            token = TOKEN.match(text, pos)
            if not token:
                self.errors.append(f"markup is not in the allowed strict form: {text[pos:pos + 30]!r}")
                return
            pos = token.end()
            if token["text"] is not None:
                self.data(token["text"])
                continue
            if "title" in self.stack and token["end"] != "title":
                self.errors.append("<title> may hold text only")
            if token["tag"]:
                self.start(token["tag"], ATTR.findall(token["attrs"]), token["slash"])
            elif token["end"]:
                self.end(token["end"])
        self.errors += [f"<{tag}> is not closed" for tag in self.stack]
        self.errors += [f"no <{tag}> element" for tag in ("html", "head", "body") if tag not in self.seen]

    def start(self, tag, pairs, slash):
        names = [a for a, _ in pairs]
        attrs = dict(pairs)
        if tag not in TAGS:
            self.errors.append(f"element <{tag}> is not allowed")
        for name in sorted(set(names) - ATTRS):
            self.errors.append(f"attribute '{name}' on <{tag}> is not allowed")
        if len(names) != len(set(names)):
            self.errors.append(f"repeated attribute on <{tag}>")
        if slash and tag not in VOID:
            self.errors.append(f"<{tag}/> is not valid HTML")
        self.place(tag)
        self.links(tag, attrs)
        if tag == "meta":
            self.meta(attrs)
        if self.depth and (tag not in WARNING_TAGS or attrs):
            self.errors.append(f"<{tag}> is not allowed inside the first warning (only p, strong, em, "
                               "without attributes)")
        if tag not in INLINE:
            self.separate()
        if tag == "img":
            self.with_alt.append(attrs.get("alt", ""))
        if self.depth:
            self.warning_elements += 1
            if self.warning_elements == MAX_WARNING_ELEMENTS + 1:
                self.errors.append("too many elements inside the first warning")
            if tag not in VOID:
                self.warning_marks.append(len(self.warning))
        if self.stack == ["html", "body"] and not self.seen_first:
            self.seen_first = True
            if tag == "div" and attrs == {"id": "first-warning"}:
                self.depth = len(self.stack) + 1
            else:
                self.errors.append("the first element of <body> is not <div id=\"first-warning\">")
        if tag not in VOID:
            self.stack.append(tag)
            if slash:
                self.end(tag)

    def place(self, tag):
        """html > head (meta, title, link), then body; browsers move anything else."""
        if tag == "html":
            ok = not self.stack and tag not in self.seen
        elif tag in ("head", "body"):
            ok = self.stack == ["html"] and tag not in self.seen and (tag == "head" or "head" in self.seen)
        elif self.stack[:2] == ["html", "head"]:
            ok = len(self.stack) == 2 and tag in HEAD_TAGS
        else:
            ok = self.stack[:2] == ["html", "body"] and tag not in HEAD_TAGS
        if not ok:
            self.errors.append(f"<{tag}> is not allowed here")
        if tag in ("html", "head", "body"):
            self.seen.add(tag)

    def meta(self, attrs):
        if "charset" in attrs:
            if self.charset is not None:  # a browser would use the first
                self.errors.append("repeated meta charset")
            self.charset = attrs["charset"].lower()
        if "http-equiv" in attrs:
            key = attrs["http-equiv"].lower()
            if key not in EQUIV or key in self.equiv:
                self.errors.append(f"meta http-equiv '{key}' is repeated or not allowed")
            self.equiv[key] = attrs.get("content", "")
        if "name" in attrs and META_NAMES.get(attrs["name"]) != attrs.get("content"):
            self.errors.append(f"meta name '{attrs['name'][:40]}' or its content is not allowed "
                               f"(only {', '.join(META_NAMES)} with the template's values)")

    def links(self, tag, attrs):
        for name in ("href", "src"):
            if name not in attrs:
                continue
            value = attrs[name]
            if LOCAL.fullmatch(value) or (tag == "a" and name == "href" and OFFICIAL.fullmatch(value)):
                continue
            self.errors.append(f"<{tag} {name}>: '{value[:80]}' is not same-site or an official page")
        if tag == "link":
            if attrs.get("rel") != "stylesheet":
                self.errors.append("only <link rel=\"stylesheet\"> is allowed")
            if attrs.get("href") != STYLESHEET:
                self.errors.append(f"the only stylesheet is the .css file {STYLESHEET}")

    def end(self, tag):
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> does not close the open element")
            return
        self.stack.pop()
        if tag not in INLINE:
            self.separate()
        if self.depth and len(self.stack) >= self.depth:  # an element inside the warning
            if not "".join(self.warning[self.warning_marks.pop():]).strip(SPACE):
                self.errors.append(f"empty <{tag}> inside the first warning")
        if len(self.stack) < self.depth:
            self.depth = 0

    def separate(self):
        """A break around an element that is not inline, so also between paragraphs of the warning."""
        self.visible.append(" ")
        if self.depth:
            self.warning.append(" ")

    def data(self, data):
        for view in (self.visible, self.unbroken, self.with_alt):
            view.append(data)
        if self.depth:
            self.warning.append(data)
        elif not data.strip(SPACE):
            return
        elif self.stack[:2] == ["html", "body"]:
            if not self.seen_first:
                self.seen_first = True
                self.errors.append("text comes before the first warning")
        elif self.stack != ["html", "head", "title"]:
            self.errors.append("text outside <title> and <body>")


def check_page(text, template):
    """(violations, onion-location value or None, views).

    views is (spaced, joined). Spaced: the file as written and the text as laid out. Joined: the
    text with no element breaks, without and with alt text, where neighbouring words run together.
    """
    page = Page(text)
    errors = page.errors
    # Only HTML's own white space collapses; a no-break or wide space stays and fails the match.
    warning = re.sub(f"[{SPACE}]+", " ", "".join(page.warning)).strip(SPACE).replace("&#39;", "'")
    errors += [f"first warning lacks: {s}" for s in (STOP, FIRST) if s not in warning]
    if warning != WARNING:
        errors.append("the first warning differs from the required text")
    if page.charset != "utf-8":
        errors.append("no <meta charset=\"utf-8\">")
    if page.equiv.get("content-security-policy") != CSP:
        errors.append("Content-Security-Policy meta is missing or differs from the required value")
    where = page.equiv.get("onion-location")
    if where is None:
        errors.append("no onion-location meta")
    elif not template and not ONION_URL.fullmatch(where):
        errors.append("onion-location is not an http v3 onion URL")
    views = ((text, "".join(page.visible)), ("".join(page.unbroken), "".join(page.with_alt)))
    return errors, where, views


def css_ok(text):
    # Refused anywhere, comments included: without them "/*" can only start a comment.
    if any(c in text for c in "\"'@\\") or "url(" in text.lower() or CONTROL.search(text):
        return False
    text = re.sub(r"(?s)/\*.*?\*/", " ", text)
    if "/*" in text or text.count("{") != text.count("}"):
        return False
    for body in re.findall(r"\{([^{}]*)\}", text):
        for decl in filter(None, (d.strip(SPACE) for d in body.split(";"))):
            prop, sep, value = decl.partition(":")
            allowed = CSS_VALUES.get(prop.strip(SPACE).lower())
            if not sep or not allowed or not allowed.fullmatch(value.strip(SPACE)):
                return False
    # One "{" before each "}" and nothing after the last rule; linear in the size of the file.
    *rules, tail = text.split("}")
    return all(rule.count("{") == 1 for rule in rules) and not tail.strip(SPACE)


def read_bytes(path, max_bytes):
    if not path.is_file():
        raise CannotCheck(f"{path}: not a regular file")
    with path.open("rb") as f:
        return f.read(max_bytes + 1)


def png_ok(data):
    """A PNG chunk stream from IHDR to IEND with nothing after it (CRCs are not checked)."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or data[12:16] != b"IHDR":
        return False
    pos = 8
    while pos + 12 <= len(data):
        length, kind = int.from_bytes(data[pos:pos + 4], "big"), data[pos + 4:pos + 8]
        pos += 12 + length
        if kind == b"IEND":
            return length == 0 and pos == len(data)
    return False


def binary_ok(rel, data):
    if ZIP_END in data:
        return False
    if rel == SIGNATURE:
        windows = data.startswith(b"MZ") and b"\0" in data[:64]
        return len(data) <= MAX_SIG and not windows and not data.startswith(EXECUTABLE)
    return rel.endswith(".png") and len(data) <= MAX_PNG and png_ok(data)


def statement_addresses(text):
    """(active, active and standby) from the 16 §11.1 statement, or None if unusable."""
    try:
        body = json.loads(text)
        if body["format"] != "candor-onion-address/v1":
            return None
        active, standby = body["active"], body.get("standby", [])
    except (ValueError, TypeError, KeyError):
        return None
    if not isinstance(active, list) or not isinstance(standby, list) or not active:
        return None
    if not all(isinstance(a, str) and ONION.fullmatch(a) for a in active + standby):
        return None
    return set(active), set(active + standby)


def onion_mentions(spaced, joined):
    """Every onion name in the views of a file, in lower case."""
    found = {m.lower() for view in spaced for m in ONION_MENTION.findall(view)}
    return found | {re.sub(r"\s", "", m).lower() for view in spaced + joined
                    for m in SPLIT_ONION.findall(view)}


def check_addresses(site, files, texts):
    """Published mode: one onion-location, and no address the statement does not list."""
    if STATEMENT not in files:
        return []  # reported as missing
    listed = statement_addresses(read(site / STATEMENT))
    if listed is None:
        return [f"{STATEMENT}: not a candor-onion-address/v1 statement with active addresses"]
    active, known = listed
    errors, locations = [], set()
    for rel, (where, views) in texts.items():
        match = ONION_URL.fullmatch(where or "")
        if match:
            locations.add(match[1])
            if match[1] not in active:
                errors.append(f"{rel}: onion-location is not an active address in the statement")
        if rel != STATEMENT:  # it also lists revoked addresses
            errors += [f"{rel}: '{a[:80]}' is not in the address statement"
                       for a in sorted(onion_mentions(*views) - known)]
    if len(locations) > 1:
        errors.append("onion-location differs between pages")
    return errors


def check(site, template=False):
    """Sorted list of violations."""
    files = walk(site)
    if "index.html" not in files:
        raise CannotCheck(f"{site}: no index.html")
    errors, texts = [], {}  # texts: path -> (onion-location or None, views)
    for rel in files:
        suffix = pathlib.PurePosixPath(rel).suffix
        if suffix == ".png" or rel == SIGNATURE:
            data = read_bytes(site / rel, MAX_PNG)
            if not data.strip():
                errors.append(f"{rel}: empty")
            elif not binary_ok(rel, data):
                errors.append(f"{rel}: not a plain PNG image or small detached signature "
                              "(C-37 hosts no downloads)")
            continue
        if suffix not in TEXT:
            errors.append(f"{rel}: file type not allowed (C-37 hosts no downloads)")
            continue
        text = read(site / rel)
        if not text.strip():
            errors.append(f"{rel}: empty")
        if CONTROL.search(text):
            errors.append(f"{rel}: control character (not a plain text file)")
        if any(unicodedata.category(c) == "Cf" for c in text):
            errors.append(f"{rel}: invisible or direction-changing character")
        where, views = None, ((text,), ())
        if suffix == ".html":
            found, where, views = check_page(text, template)
            errors += [f"{rel}: {e}" for e in found]
        texts[rel] = (where, views)
        if suffix == ".css" and not css_ok(text):
            errors.append(f"{rel}: stylesheet has a property, value or rule that is not allowed "
                          "(it could hide or move the warning, or load something)")
        every = views[0] + views[1]
        if template and (onion_mentions(*views) or any(EMAIL.search(v) for v in every)):
            errors.append(f"{rel}: a template must not contain an onion or e-mail address")
        if not template and any(PLACEHOLDER.search(v) for v in every):
            errors.append(f"{rel}: placeholder left")
    if not template:
        errors += [f"{f}: missing" for f in PUBLISH_FILES if f not in files]
        errors += check_addresses(site, files, texts)
    return sorted(set(errors))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("site", type=pathlib.Path)
    ap.add_argument("--template", action="store_true")
    args = ap.parse_args(argv)
    try:
        errors = check(args.site, args.template)
    except (CannotCheck, OSError, ValueError, RecursionError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"ERROR {error}")
    print(f"{len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
