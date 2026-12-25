# SPDX-License-Identifier: AGPL-3.0-or-later
"""Makes the release digest list from a source tree (normally a checkout of the release tag).

It reads the Rust sources of source-ui and intake-web as text, with strict patterns: a
construct that is missing, repeated or shaped differently stops generation. Nothing is built.
`minify_css` mirrors the function of the same name in candor-source-ui `page.rs`; if that one
changes, the watcher reports a mismatch until this one follows.
"""
import base64
import hashlib
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import lint_io  # noqa: E402

import releaselist  # noqa: E402

_UI = "crates/candor-source-ui/"
_WEB = "crates/candor-intake-web/src/"
PAGE_RS, CSS, ROUTES_RS = _UI + "src/page.rs", _UI + "static/source.css", _UI + "src/routes.rs"
LOCALE_RS, TOKEN_RS = _UI + "src/locale.rs", _WEB + "token.rs"
LIMITS_RS, HTTP_RS = _WEB + "limits.rs", _WEB + "http.rs"
INPUTS = (PAGE_RS, CSS, ROUTES_RS, LOCALE_RS, TOKEN_RS, LIMITS_RS, HTTP_RS)

# Every GET page an anonymous first-time visitor gets (11 §5.5); "/" also serves the landing page.
STATIC_SCREENS = ("Landing", "Safety", "SafetyTips", "Status", "New", "Login")
_STRING = r'"((?:[^"\\]|\\.)*)"'


class CannotGenerate(Exception):
    pass


def _one(pattern, text, what):
    matches = list(re.finditer(pattern, text, re.S))
    if len(matches) != 1:
        raise CannotGenerate(f"{what}: expected once in the source, found {len(matches)}")
    return matches[0]


def _unescape(literal, what):
    """A Rust string literal body that uses only `\\n`, `\\"` and line continuation."""
    def replace(match):
        if match[1].startswith("\n"):
            return ""
        if match[1] in ('n', '"'):
            return "\n" if match[1] == "n" else '"'
        raise CannotGenerate(f"{what}: unsupported string escape")

    return re.sub(r"\\(\n[ \t\n]*|.)", replace, literal)


def minify_css(source):
    """Comments and line breaks removed, lines trimmed."""
    out, at = [], 0
    while (start := source.find("/*", at)) >= 0:
        out.append(source[at:start])
        end = source.find("*/", start)
        at = len(source) if end < 0 else end + 2
    out.append(source[at:])
    return "".join(line.strip() for line in "".join(out).split("\n"))


def _csp(page, style):
    _one(r'const STYLESHEET_SOURCE: &str = include_str!\("\.\./static/source\.css"\);', page,
         "stylesheet source")
    _one(r"LazyLock::new\(\|\| minify_css\(STYLESHEET_SOURCE\)\)", page, "stylesheet minifier")
    _one(r"let digest = Sha256::digest\(stylesheet\(\)\.as_bytes\(\)\);", page, "stylesheet hash")
    _one(r'"sha256-\{\}",\s*base64::engine::general_purpose::STANDARD\.encode', page, "hash format")
    template = _unescape(_one(
        r"pub fn content_security_policy\(\) -> String \{\s*format!\(\s*" + _STRING
        + r",\s*stylesheet_hash\(\)\s*\)\s*\}", page, "content_security_policy")[1], "CSP")
    if template.count("{}") != 1 or re.search(r"[{}]", template.replace("{}", "")):
        raise CannotGenerate("CSP: unexpected placeholders")
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode("ascii")
    return template.replace("{}", "sha256-" + digest)


def _page_headers(page, csp, permissions, body_bytes, language):
    block = _one(
        r"pub\(crate\) fn html_headers\(\s*content_language: &str,\s*body_len: usize,\s*"
        r"clear_site_data: bool,\s*\) -> Vec<\(&'static str, String\)> \{\s*let mut h = vec!\["
        r"(.*?)\n    \];\s*if clear_site_data \{\s*h\.push\(\(\s*\"Clear-Site-Data\",\s*" + _STRING
        + r"\.to_owned\(\),\s*\)\);\s*\}\s*h\n\}", page, "html_headers")[1]
    computed = {
        "body_len.to_string()": str(body_bytes),
        "content_security_policy()": csp,
        "PERMISSIONS_POLICY.to_owned()": permissions,
        "content_language.to_owned()": language,
    }
    entry = re.compile(r'\s*\("([A-Za-z0-9-]+)", (?:' + _STRING + r"\.to_owned\(\)|("
                       + "|".join(map(re.escape, computed)) + r"))\),")
    headers, at = [], 0
    while match := entry.match(block, at):
        value = computed[match[3]] if match[3] else _unescape(match[2], match[1])
        headers.append([match[1], value])
        at = match.end()
    if not headers or block[at:].strip():
        raise CannotGenerate("html_headers: an entry has an unknown shape")
    return headers


def _robots(page):
    block = _one(r"pub fn robots_txt\(\) -> Page \{(.*?)\n\}", page, "robots_txt")[1]
    text = _unescape(_one(r"let text = " + _STRING + r";", block, "robots text")[1], "robots")
    content_type = _one(r'ct\.1 = "([^"\\]*)"\.to_owned\(\);', block, "robots content type")[1]
    for pattern, what in (
            (r"let class = SizeClass::P1;", "robots size class"),
            (r"body\.resize\(class\.bytes\(\), b' '\);", "robots padding"),
            (r'html_headers\("en", body\.len\(\), false\)', "robots headers"),
            (r'headers\.retain\(\|\(n, _\)\| \*n != "Content-Language"\);', "robots retain")):
        _one(pattern, block, what)
    return text.encode("utf-8"), content_type


def _paths(routes, locale):
    arms = dict(re.findall(r'Route::(\w+) => "([^"\\]*)",', routes))
    tags = dict(re.findall(r'Locale::(\w+) => "([A-Za-z-]+)",', locale))
    listed = _one(r"pub const PRODUCTION: \[Locale; [0-9]+\] = \[([^\]]*)\];", locale,
                  "production locales")[1]
    paths = []
    for entry in filter(None, (e.strip() for e in listed.split(","))):
        tag = tags.get(entry.removeprefix("Locale::"))
        if tag is None:
            raise CannotGenerate("a production locale has no tag")
        for screen in STATIC_SCREENS:
            if screen not in arms:
                raise CannotGenerate(f"Route::{screen} has no path")
            paths.append((f"/{tag}{arms[screen]}", tag))
    if not paths:
        raise CannotGenerate("no production locale")
    return [("/", paths[0][1])] + paths


def _cookie(token, limits, http):
    attributes = _one(
        r"pub fn pre_set_cookie\(cpre_hex: &str\) -> Zeroizing<String> \{\s*"
        r"let mut s = Zeroizing::new\(String::with_capacity\([0-9]+\)\);\s*"
        r"s\.push_str\(crate::http::PRE_SESSION_COOKIE\);\s*s\.push\('='\);\s*"
        r'''s\.push_str\(cpre_hex\);\s*s\.push_str\("([^"\\]*)"\);\s*'''
        r"s\.push_str\(&PRE_SESSION_LIFETIME_SECS\.to_string\(\)\);\s*s\s*\}", token,
        "pre_set_cookie")[1]
    name = _one(r'pub const PRE_SESSION_COOKIE: &str = "([A-Za-z0-9_-]+)";', http, "cookie name")[1]
    life = _one(r"pub const PRE_SESSION_LIFETIME_SECS: u64 = ([0-9]+)(?: \* ([0-9]+))?;", limits,
                "cookie lifetime")
    return {"name": name, "attributes": attributes + str(int(life[1]) * int(life[2] or 1))}


def build(root):
    """The release list (a dict in the `releaselist` format) for the tree at `root`."""
    try:
        text = {name: lint_io.read(pathlib.Path(root, name)) for name in INPUTS}
    except (lint_io.CannotCheck, OSError) as e:
        raise CannotGenerate(f"cannot read the tree: {e}") from None
    page = text[PAGE_RS]
    style = minify_css(text[CSS])
    csp = _csp(page, style)
    permissions = _unescape(_one(r"pub const PERMISSIONS_POLICY: &str = " + _STRING + ";", page,
                                 "PERMISSIONS_POLICY")[1], "PERMISSIONS_POLICY")
    head_bytes = int(_one(r"const HEAD_BYTES: usize = ([0-9_]+);", page, "HEAD_BYTES")[1])
    p1 = int(_one(r"pub fn bytes\(self\) -> usize \{\s*match self \{\s*SizeClass::P1 => ([0-9_]+),",
                  page, "P1 size")[1])
    routes = [{"path": path, "type": "page", "language": tag, "body_bytes": p1,
               "headers": _page_headers(page, csp, permissions, p1, tag)}
              for path, tag in _paths(text[ROUTES_RS], text[LOCALE_RS])]
    robots, content_type = _robots(page)
    headers = _page_headers(page, csp, permissions, p1, "en")
    headers = [[n, content_type if n == "Content-Type" else v]
               for n, v in headers if n != "Content-Language"]
    routes.append({"path": "/robots.txt", "type": "static", "body_bytes": p1,
                   "body_sha256": hashlib.sha256(robots.ljust(p1, b" ")).hexdigest(),
                   "headers": headers})
    release = {"format": releaselist.FORMAT, "head_bytes": head_bytes,
               "style_sha256": hashlib.sha256(style.encode("utf-8")).hexdigest(),
               "pre_session_cookie": _cookie(text[TOKEN_RS], text[LIMITS_RS], text[HTTP_RS]),
               "routes": routes}
    try:
        releaselist.dump(release)
    except releaselist.BadList as e:
        raise CannotGenerate(str(e)) from None
    return release
