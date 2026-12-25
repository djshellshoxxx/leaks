#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Reads colour design tokens and colour uses from one stylesheet (read-only).

Understands what the Candor source UI uses: `:root{--name:#hex}`, an override block in
`@media (prefers-color-scheme:dark)`, and `var(--name)`, cascaded in file order. Reported as
problems: literal and named colours, `transparent` outside gradients, system colours outside
`@media (forced-colors:active)`, opacity, filters and blend modes. CSS nesting and escapes
are refused. This is a list of known ways around the tokens, not a proof that there are no
others (images, `all:unset` and the colours inside forced-colors mode are not checked).
"""
import re

from toolpath import CannotCheck

_STRING = r""""(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'"""
_STRINGS = re.compile(_STRING)
_COMMENT = re.compile(rf"({_STRING})|/\*.*?\*/", re.S)  # a "/*" inside a string is not a comment
_VAR = re.compile(r"var\(\s*(--[\w-]+)", re.I)  # function names ignore case, tokens do not
_HEX = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_LITERAL = re.compile(r"#[0-9a-fA-F]{3,8}\b|\b(?:rgba?|hsla?|hwb|lab|lch|oklab|oklch|color|color-mix|light-dark)\(", re.I)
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
_SYSTEM = frozenset("""accentcolor accentcolortext activetext buttonborder buttonface buttontext canvas
canvastext field fieldtext graytext highlight highlighttext linktext mark marktext selecteditem
selecteditemtext visitedtext activeborder activecaption appworkspace background buttonhighlight buttonshadow
captiontext inactiveborder inactivecaption inactivecaptiontext infobackground infotext menu menutext scrollbar
threeddarkshadow threedface threedhighlight threedlightshadow threedshadow window windowframe
windowtext""".split())
_FORCED = "@media(forced-colors:active)"
_URL = re.compile(r"url\([^)]*\)", re.I)
_GRADIENT = re.compile(r"(?:repeating-)?(?:linear|radial|conic)-gradient\(", re.I)
# these change the colour on screen whatever the tokens say
_REPAINTS = re.compile(r"^(?:-webkit-)?(?:(?:fill-|stroke-)?opacity|(?:backdrop-)?filter|"
                       r"(?:mix|background)-blend-mode)$")
_UNCHANGED = frozenset(("1", "1.0", "100%", "none", "normal"))
# values here are names, not paint: "window" or "transparent" in them is no colour
_NAMES_ONLY = re.compile(r"^(?:transition|animation|will-change|grid|font)")


def parse(css):
    """[(context tuple of @-rule preludes, selector, [(property, value)])] in file order."""
    text = _COMMENT.sub(lambda m: m.group(1) or " ", css)
    bare = _STRINGS.sub(" ", text)
    if "/*" in bare:
        raise CannotCheck("unterminated CSS comment")
    if "\\" in bare:
        raise CannotCheck("CSS escapes outside strings are not supported")
    rules, stack, buf, quote = [], [], [], None
    for c in text:
        if quote:
            buf.append(c)
            quote = None if c == quote else quote
        elif c in "\"'":
            quote = c
            buf.append(c)
        elif c == "{":
            prelude = "".join(buf)
            if any(not s.startswith("@") for s in stack) or ";" in _STRINGS.sub("", prelude):
                raise CannotCheck("CSS nesting or a statement before a block is not supported")
            stack.append(" ".join(prelude.split()))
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


def _drop_transparent_stops(value):
    """`value` with `transparent` removed from gradient arguments, where it paints no text."""
    out, pos = [], 0
    for m in _GRADIENT.finditer(value):
        if m.start() < pos:
            continue
        depth, end = 1, m.end()
        while end < len(value) and depth:
            depth += {"(": 1, ")": -1}.get(value[end], 0)
            end += 1
        out += [value[pos:m.start()], re.sub(r"(?i)\btransparent\b", " ", value[m.start():end])]
        pos = end
    return "".join(out) + value[pos:]


def _escapes(name, value, forced):
    """True if the declaration can paint a colour that no token pair covers."""
    prop = name.lower()
    if _REPAINTS.match(prop):
        return value.lower().removesuffix("!important").strip() not in _UNCHANGED
    bare = _URL.sub(" ", _STRINGS.sub(" ", value))
    if _LITERAL.search(bare):
        return True
    words = {w.lower() for w in _WORD.findall(_drop_transparent_stops(bare))}
    if _NAMES_ONLY.match(prop):
        return bool(words & _NAMED)
    return bool(words & (_NAMED | {"transparent"} | (frozenset() if forced else _SYSTEM)))


def themes(css):
    """({'light': {token: hex}, 'dark': {...}}, set of tokens used by var(), problems)."""
    light, dark, used, problems = {}, {}, set(), []
    for context, selector, declarations in parse(css):
        where = tuple(map(_squash, context))
        targets = ()
        if selector == ":root" and where == ():
            targets = (light, dark)  # a later plain :root also wins over the dark block
        elif selector == ":root" and where == ("@media(prefers-color-scheme:dark)",):
            targets = (dark,)
        for name, value in declarations:
            used.update(_VAR.findall(value))
            if name.startswith("--"):
                if not targets:
                    problems.append(f"token {name} defined outside the light or dark :root")
                elif not _HEX.match(value):
                    problems.append(f"token {name}: {value!r} is not a #rgb or #rrggbb colour")
                else:
                    for target in targets:
                        target[name] = value
                continue
            if _escapes(name, value, _FORCED in where):
                problems.append(f"{selector}: literal colour in {name}:{value} bypasses the tokens")
    if not light:
        problems.append("no colour tokens in :root")
    problems += [f"var({n}) is used but not defined" for n in sorted(used - set(light))]
    problems += [f"token {n} exists only in the dark theme" for n in sorted(set(dark) - set(light))]
    return {"light": light, "dark": dark}, used, problems
