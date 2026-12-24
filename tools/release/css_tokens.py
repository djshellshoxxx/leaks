#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reads colour design tokens and colour uses from one stylesheet (read-only).

Understands what the Candor source UI uses: `:root{--name:#hex}`, an override block in
`@media (prefers-color-scheme:dark)`, and `var(--name)`. Anything that would let a colour
escape the token contrast check is reported as a problem.
"""
import re

from toolpath import CannotCheck

_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_VAR = re.compile(r"var\(\s*(--[\w-]+)")
_HEX = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_LITERAL = re.compile(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\(")
_WORD = re.compile(r"(?<![\w-])[a-zA-Z]+(?![\w(-])")
_NAMED = frozenset("""aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue
blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue
darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid
darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink
deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold
goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush
lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey
lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime
limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen
mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin
navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise
palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red rosybrown royalblue
saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey snow
springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen""".split())
_COLOUR_PROPERTY = re.compile(r"^(?:color|background(?:-.*)?|border(?:-.*)?|outline(?:-.*)?|fill|stroke|"
                              r".*-color|.*shadow)$")


def parse(css):
    """[(context tuple of @-rule preludes, selector, [(property, value)])] in file order."""
    text = _COMMENT.sub(" ", css)
    if "/*" in text:
        raise CannotCheck("unterminated CSS comment")
    rules, stack, buf, quote = [], [], [], None
    for c in text:
        if quote:
            buf.append(c)
            quote = None if c == quote else quote
        elif c in "\"'":
            quote = c
            buf.append(c)
        elif c == "{":
            stack.append(" ".join("".join(buf).split()))
            buf = []
        elif c == "}":
            if not stack:
                raise CannotCheck("unbalanced braces in CSS")
            selector = stack.pop()
            body = "".join(buf).strip()
            buf = []
            if body:
                pairs = [d.split(":", 1) for d in body.split(";") if d.strip()]
                if any(len(p) != 2 for p in pairs) or selector.startswith("@"):
                    raise CannotCheck(f"cannot read the declarations of {selector!r}")
                rules.append((tuple(stack), selector, [(k.strip(), v.strip()) for k, v in pairs]))
        else:
            buf.append(c)
    if stack or quote or "".join(buf).strip():
        raise CannotCheck("unbalanced CSS")
    return rules


def _squash(prelude):
    return prelude.replace(" ", "")


def themes(css):
    """({'light': {token: hex}, 'dark': {...}}, set of tokens used by var(), problems)."""
    light, dark, used, problems = {}, {}, set(), []
    for context, selector, declarations in parse(css):
        where = tuple(map(_squash, context))
        target = None
        if selector == ":root" and where == ():
            target = light
        elif selector == ":root" and where == ("@media(prefers-color-scheme:dark)",):
            target = dark
        for name, value in declarations:
            used.update(_VAR.findall(value))
            if name.startswith("--"):
                if target is None:
                    problems.append(f"token {name} defined outside the light or dark :root")
                elif not _HEX.match(value):
                    problems.append(f"token {name}: {value!r} is not a #rgb or #rrggbb colour")
                else:
                    target[name] = value
                continue
            named = _COLOUR_PROPERTY.match(name.lower()) and any(
                w.lower() in _NAMED for w in _WORD.findall(value))
            if named or _LITERAL.search(value):
                problems.append(f"{selector}: literal colour in {name}:{value} bypasses the tokens")
    if not light:
        problems.append("no colour tokens in :root")
    resolved = {"light": light, "dark": {**light, **dark}}
    problems += [f"var({n}) is used but not defined" for n in sorted(used - set(light))]
    problems += [f"token {n} exists only in the dark theme" for n in sorted(set(dark) - set(light))]
    return resolved, used, problems
