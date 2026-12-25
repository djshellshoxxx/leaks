# SPDX-License-Identifier: AGPL-3.0-or-later
"""Checks the HTML of a watched static source-UI page. Trust Path: parses hostile input.

This is not an HTML parser. It accepts only a strict subset that source-ui emits: every `<`
starts the doctype, the one padding comment or an allow-listed tag with double-quoted
attributes; no `<` or `>` in a value; `structure` wants every element closed in order.
Anything else is a finding. Text content and translations are not compared. Forms, their
controls and their positions are judged per screen by `forms`. No browser is run: whether an
element is visible on screen is not measured.
"""
import collections
import hashlib
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import forms  # noqa: E402
import structure  # noqa: E402

MAX_FINDINGS = 16

_TEXT = frozenset({"class", "dir", "lang"})
_LABELLED = frozenset({"aria-labelledby", "aria-label", "class", "id"})
# tag -> attribute names; the markup of the anonymous screens S01, S02, S02b, S03, S04 and S11.
TAGS = {
    "a": _TEXT | {"href", "hreflang", "aria-current"},
    "aside": _LABELLED, "nav": _LABELLED, "section": _LABELLED,
    "div": _LABELLED | {"role"},
    "body": frozenset(), "br": frozenset(), "dd": frozenset(), "dl": frozenset(),
    "footer": frozenset(), "head": frozenset(), "header": frozenset(), "strong": frozenset(),
    "summary": frozenset(), "title": frozenset(), "ul": frozenset(), "ol": frozenset(),
    "h1": frozenset(), "h3": frozenset(), "h2": frozenset({"id"}),
    "bdi": frozenset(), "fieldset": frozenset(), "legend": frozenset(),
    "code": _TEXT | {"aria-hidden"}, "span": _TEXT | {"aria-hidden", "id"},
    "p": _TEXT | {"id"}, "li": _TEXT | {"aria-current"},
    "details": frozenset({"id"}), "dt": frozenset({"id"}),
    "html": frozenset({"dir", "lang"}), "main": frozenset({"id", "tabindex"}),
    "svg": frozenset({"aria-hidden", "class", "focusable", "viewBox"}), "path": frozenset({"d"}),
    **forms.ATTRIBUTES,
    "link": frozenset({"href", "rel"}), "meta": frozenset({"charset", "content", "name"}),
    "style": frozenset(),
}
TAG_RE = re.compile(
    r'<(/?)([a-z][a-z0-9]{0,15})((?:[ \t\r\n]+[A-Za-z][A-Za-z0-9-]{0,31}(?:="[^"<>]*")?)*)'
    r'[ \t\r\n]*(/?)>')
ATTR_RE = re.compile(r'([A-Za-z][A-Za-z0-9-]*)(="([^"<>]*)")?')
PAD_RE = re.compile(r"<!-- *--></body>")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Same-origin path or fragment only: no scheme, `//`, backslash, space or character reference.
HREF_RE = re.compile(r"/(?!/)[A-Za-z0-9/_.-]*(?:#[A-Za-z0-9_-]+)?|#[A-Za-z0-9_-]+")
# `.skip` is the one released class that takes an element out of the flow without clipping it,
# so that it could cover the page: it is released on the skip link alone.
SKIP_LINK = {"class": "skip", "href": "#main"}
META = ({"charset": "utf-8"},
        {"name": "viewport", "content": "width=device-width, initial-scale=1"},
        {"name": "referrer", "content": "no-referrer"})


def _values_ok(tag, attrs):
    """The other elements that load or navigate have their exact released form."""
    if "&" in attrs.get("class", ""):  # a browser would decode it to another class name
        return False
    if tag == "meta":
        return attrs in META
    if tag == "link":
        return attrs == {"rel": "icon", "href": "data:,"}
    if tag == "a":
        return bool(HREF_RE.fullmatch(attrs.get("href", "")))
    return True


def check_page(body, style_sha256, language, screen):
    """Findings (printable ASCII, no page content beyond tag and attribute names)."""
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return ["page is not UTF-8"]
    if CONTROL_RE.search(text):
        return ["page holds control characters"]
    findings = []

    def add(message):
        if len(findings) < MAX_FINDINGS:
            findings.append(message[:200])

    doctype = "<!DOCTYPE html>"
    if not text.startswith(doctype):
        add("page does not start with the HTML doctype")
    if not text.rstrip("\r\n").endswith("</html>"):
        add("content after the end of the document")
    styles = pads = 0
    seen = collections.defaultdict(list)  # landmark or released control -> its positions
    stack = structure.Stack()
    at = len(doctype) if text.startswith(doctype) else 0
    while (at := text.find("<", at)) >= 0 and len(findings) < MAX_FINDINGS:
        if pad := PAD_RE.match(text, at):
            pads += 1
            at = pad.end() - len("</body>")
            continue
        match = TAG_RE.match(text, at)
        if not match:
            add(f"markup outside the released grammar at character {at}")
            at += 1
            continue
        closing, tag, raw_attrs = match[1], match[2], match[3]
        at = match.end()
        if tag not in TAGS:
            add(f"unexpected element <{tag}>")
            continue
        if closing:
            if raw_attrs or match[4]:
                add(f"malformed end tag </{tag}>")
            if problem := stack.end(tag):
                add(problem)
            continue
        attrs = {}
        for name, _, value in ATTR_RE.findall(raw_attrs):
            if name in attrs or name not in TAGS[tag]:
                add(f"unexpected or repeated attribute {name} on <{tag}>")
            attrs[name] = value
        if tag in forms.TAGS:
            name = forms.control(tag, attrs, language, screen)
            ok = name is not None
        elif "skip" in attrs.get("class", "").split():
            name, ok = "skip link", tag == "a" and attrs == SKIP_LINK
        else:
            name, ok = tag, _values_ok(tag, attrs)
        seen[name].append(stack.position)
        if not ok:
            add(f"<{tag}> differs from the released form")
        css_class = attrs.get("class")
        if tag == "form" and name:
            label = name
        else:
            label = f"{tag}.{css_class}" if css_class else tag
        if problem := stack.start(tag, label, bool(match[4])):
            add(problem)
        if tag == "style":
            styles += 1
            end = text.find("</style>", at)
            if end < 0:
                add("unterminated <style>")
                break
            if hashlib.sha256(text[at:end].encode("utf-8")).hexdigest() != style_sha256:
                add("inline stylesheet differs from the release")
            at = end
    if len(findings) < MAX_FINDINGS:
        if styles != 1:
            add(f"expected one inline stylesheet, found {styles}")
        if pads != 1:
            add(f"expected one padding comment, found {pads}")
        if tag := stack.unclosed():
            add(f"unclosed <{tag}>")
        for name, places in forms.required(screen).items():
            count, found = len(places), seen.get(name, [])
            if len(found) != count:
                add(f"expected {'one' if count == 1 else count} {name}, found {len(found)}")
            elif sorted(found) != sorted(places):
                add(f"{name} is not where the release has it")
    return findings
