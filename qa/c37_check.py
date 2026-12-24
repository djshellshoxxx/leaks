#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static check of a C-37 information site (16 §11.3, 17 §4.11, 05 §7, META-024, NET-025).

Usage: python3 qa/c37_check.py DIR [--template]
  --template  the shipped template: placeholders allowed, invented addresses refused.
  default     a site about to be published: no placeholder may remain.

Exit codes: 0 pass, 1 violations, 2 could not check.

It reads files only. It does not render (so it is not the 320x568 first-viewport snapshot of
SOPS-055), does not see the web server's headers or logs, and does not verify the signature
of the onion address statement.
"""
import argparse
import html.parser
import pathlib
import re
import sys
from urllib.parse import urlsplit

sys.path.append(str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
from lint_io import CannotCheck, read, walk  # noqa: E402

TEXT = {".html", ".css", ".txt", ".json"}
BINARY = {".png", ".sig"}  # QR image, detached signature. Anything else: C-37 hosts no downloads.
TAGS = frozenset("a body br code details div em h1 h2 h3 head header html li link main meta nav ol p "
                 "section strong summary title ul img".split())
ATTRS = frozenset("alt charset content href http-equiv id lang name rel src".split())
LINK_HOSTS = frozenset({"www.torproject.org", "tails.net"})
EQUIV = {"content-security-policy", "onion-location"}
CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'"
STOP = "If you are on a work device or work network, stop here"
FIRST = "Find this site's address without using a work device or work network"  # GC-43
ONION = re.compile(r"[a-z2-7]{56}\.onion")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Allow-list: a property not listed here could hide or move the first warning.
CSS_PROPERTIES = frozenset({"font-family", "line-height", "max-width", "padding", "border"})
PUBLISH_FILES = (".well-known/security.txt", ".well-known/candor/onion-address.json",
                 ".well-known/candor/onion-address.json.sig")
VOID = {"br", "img", "link", "meta"}


class Page(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.errors, self.equiv, self.warning = [], {}, []
        self.in_body = self.seen_first = False
        self.stack = []  # open elements; strict nesting, so the warning's end is unambiguous
        self.depth = 0  # length of the stack at which the first warning was opened, or 0

    def handle_starttag(self, tag, attrs):
        names = [a for a, _ in attrs]
        attrs = {a: (v or "") for a, v in attrs}
        if tag not in TAGS:
            self.errors.append(f"element <{tag}> is not allowed")
        for name in sorted(set(names) - ATTRS):
            self.errors.append(f"attribute '{name}' on <{tag}> is not allowed")
        if len(names) != len(set(names)):
            self.errors.append(f"repeated attribute on <{tag}>")
        self.links(tag, attrs)
        if tag == "meta" and "http-equiv" in attrs:
            key = attrs["http-equiv"].lower()
            if key not in EQUIV or key in self.equiv:
                self.errors.append(f"meta http-equiv '{key}' is repeated or not allowed")
            self.equiv[key] = attrs.get("content", "")
        if self.in_body and not self.seen_first:
            self.seen_first = True
            if tag == "div" and attrs == {"id": "first-warning"}:
                self.depth = len(self.stack) + 1
            else:
                self.errors.append("the first element of <body> is not <div id=\"first-warning\">")
        if tag not in VOID:
            self.stack.append(tag)
        self.in_body = self.in_body or tag == "body"

    def handle_startendtag(self, tag, attrs):
        if tag not in VOID:
            self.errors.append(f"<{tag}/> is not valid HTML")
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def links(self, tag, attrs):
        for name in ("href", "src"):
            if name not in attrs:
                continue
            value = attrs[name]
            parts = urlsplit(value)
            local = not parts.scheme and not parts.netloc and "\\" not in value and value == value.strip()
            if local:
                continue
            if tag == "a" and name == "href" and parts.scheme == "https" and parts.netloc in LINK_HOSTS:
                continue
            self.errors.append(f"<{tag} {name}>: '{value[:80]}' is not same-site or an official page")
        if tag == "link" and attrs.get("rel") != "stylesheet":
            self.errors.append("only <link rel=\"stylesheet\"> is allowed")

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"</{tag}> does not close the open element")
            return
        self.stack.pop()
        if len(self.stack) < self.depth:
            self.depth = 0

    def handle_data(self, data):
        if self.depth:
            self.warning.append(data)
        elif self.in_body and not self.seen_first and data.strip():
            self.seen_first = True
            self.errors.append("text comes before the first warning")


def check_page(text, template):
    page = Page()
    page.feed(text)
    page.close()
    errors = page.errors + [f"<{tag}> is not closed" for tag in page.stack]
    warning = " ".join("".join(page.warning).split())
    errors += [f"first warning lacks: {s}" for s in (STOP, FIRST) if s not in warning]
    if page.equiv.get("content-security-policy") != CSP:
        errors.append("Content-Security-Policy meta is missing or differs from the required value")
    where = page.equiv.get("onion-location")
    if where is None:
        errors.append("no onion-location meta")
    elif not template:
        parts = urlsplit(where)
        if parts.scheme != "http" or not ONION.fullmatch(parts.netloc):
            errors.append("onion-location is not an http v3 onion URL")
    return errors


def css_ok(text):
    text = re.sub(r"(?s)/\*.*?\*/", "", text)
    if "@" in text or "\\" in text or "url(" in text.lower() or text.count("{") != text.count("}"):
        return False
    for body in re.findall(r"\{([^{}]*)\}", text):
        for decl in filter(None, (d.strip() for d in body.split(";"))):
            prop, sep, value = decl.partition(":")
            if not sep or prop.strip().lower() not in CSS_PROPERTIES or "-" in value.replace("sans-serif", ""):
                return False
    return re.sub(r"[^{}]*\{[^{}]*\}", "", text).strip() == ""


def check(site, template=False):
    """Sorted list of violations."""
    files = walk(site)
    pages = [f for f in files if f.endswith(".html")]
    if "index.html" not in pages:
        raise CannotCheck(f"{site}: no index.html")
    errors = []
    for rel in files:
        suffix = pathlib.PurePosixPath(rel).suffix
        if suffix in BINARY:
            continue
        if suffix not in TEXT:
            errors.append(f"{rel}: file type not allowed (C-37 hosts no downloads)")
            continue
        text = read(site / rel)
        if suffix == ".html":
            errors += [f"{rel}: {e}" for e in check_page(text, template)]
        if suffix == ".css" and not css_ok(text):
            errors.append(f"{rel}: stylesheet has a property, value or rule that is not allowed "
                          "(it could hide or move the warning, or load something)")
        if template and (ONION.search(text) or EMAIL.search(text)):
            errors.append(f"{rel}: a template must not contain an onion or e-mail address")
        if not template and "TODO" in text:
            errors.append(f"{rel}: placeholder left")
    if not template:
        errors += [f"{f}: missing" for f in PUBLISH_FILES if f not in files]
    return sorted(errors)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("site", type=pathlib.Path)
    ap.add_argument("--template", action="store_true")
    args = ap.parse_args(argv)
    try:
        errors = check(args.site, args.template)
    except (CannotCheck, OSError, ValueError, AssertionError, RecursionError) as e:
        print(f"CANNOT CHECK {e}", file=sys.stderr)
        return 2
    for error in errors:
        print(f"ERROR {error}")
    print(f"{len(errors)} errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
