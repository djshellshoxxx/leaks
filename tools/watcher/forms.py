# SPDX-License-Identifier: AGPL-3.0-or-later
"""The released controls of each watched screen. Pure. Trust Path: judges hostile input.

`screen` is the route path below the language prefix. A form, input, button or label must have
exactly a released set of attributes and values for its screen. `required` counts the landmarks
and controls a screen always shows; order and nesting are not checked.
"""
import re

TAGS = ("form", "input", "button", "label")
TOKEN_RE = re.compile(r"[0-9a-f]{64}")
CHANNEL_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
CHANNEL_ID_RE = re.compile(r"f-channel_id(-[1-9][0-9]{0,2})?")
CHANNEL_HINT_RE = re.compile(r"d-channel-[0-9]{1,3}")
MODE_IDS = {"anonymous": ("f-mode", "d-mode-0"), "confidential": ("f-mode-1", "d-mode-1"),
            "identified": ("f-mode-2", "d-mode-2")}
PASSPHRASE = {"type": "text", "id": "f-passphrase", "name": "passphrase", "autocomplete": "off",
              "autocapitalize": "none", "spellcheck": "false", "dir": "ltr", "maxlength": "256",
              "aria-describedby": "h-passphrase"}
# Every attribute name a released control uses.
ATTRIBUTES = {
    "form": frozenset({"action", "method"}),
    "input": frozenset(PASSPHRASE) | {"value", "checked", "disabled"},
    "button": frozenset({"type", "name", "value", "class"}),
    "label": frozenset({"for"}),
}


def _choice(attrs):
    """A channel or mode radio button of S04."""
    rest = {k: v for k, v in attrs.items() if k not in ("checked", "disabled")}
    if set(rest) != {"type", "name", "value", "id", "aria-describedby"} or rest["type"] != "radio":
        return False
    if rest["name"] == "mode":
        return MODE_IDS.get(rest["value"]) == (rest["id"], rest["aria-describedby"])
    return (rest["name"] == "channel_id" and bool(CHANNEL_RE.fullmatch(rest["value"]))
            and bool(CHANNEL_ID_RE.fullmatch(rest["id"]))
            and bool(CHANNEL_HINT_RE.fullmatch(rest["aria-describedby"])))


def _form(attrs, language, screen):
    if attrs == {"method": "post", "action": f"/{language}/leave"}:
        return "leave form"
    if screen in ("/new", "/login") and attrs == {"method": "post",
                                                  "action": f"/{language}{screen}"}:
        return f"{screen[1:]} form"
    return None


def _input(attrs, screen):
    if (set(attrs) == {"type", "name", "value"} and attrs["type"] == "hidden"
            and attrs["name"] == "csrf" and TOKEN_RE.fullmatch(attrs["value"])):
        return "token field"
    if screen == "/login" and attrs == PASSPHRASE:
        return "passphrase field"
    if screen == "/new" and _choice(attrs):
        return "choice"
    return None


def _button(attrs, screen):
    if attrs == {"type": "submit"}:
        return "plain button"
    if screen == "/new" and attrs == {"type": "submit", "class": "btn-primary"}:
        return "continue button"
    if screen == "/login":
        if attrs == {"type": "submit", "name": "action", "value": "login", "class": "btn-primary"}:
            return "open button"
        if attrs == {"type": "submit", "name": "layout", "value": "ten"}:
            return "layout button"
    return None


def _label(attrs, screen):
    target = attrs.get("for", "")
    if set(attrs) != {"for"}:
        return None
    if screen == "/login" and target == "f-passphrase":
        return "passphrase label"
    modes = {ids[0] for ids in MODE_IDS.values()}
    if screen == "/new" and (target in modes or CHANNEL_ID_RE.fullmatch(target)):
        return "choice label"
    return None


def control(tag, attrs, language, screen):
    """The name of the released control this element is, or None."""
    if tag == "form":
        return _form(attrs, language, screen)
    return {"input": _input, "button": _button, "label": _label}[tag](attrs, screen)


def required(screen):
    """How often this screen shows each landmark or control it cannot be without."""
    counts = {"header": 1, "main": 1, "footer": 1, "leave form": 1}
    if screen == "/safety":
        counts["leave form"] = 2  # the footer's and the one next to "continue"
    if screen == "/login":
        counts |= {"login form": 1, "passphrase field": 1, "open button": 1}
    return counts
