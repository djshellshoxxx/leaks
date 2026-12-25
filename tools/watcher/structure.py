# SPDX-License-Identifier: AGPL-3.0-or-later
"""The open elements of a watched page. Pure. Trust Path: judges hostile input.

Every element must be closed, in order, and nothing may sit where a browser would read it as
something else (in `<title>`, in `<svg>`, a form in a form). Anything else is a finding.
This is not a browser's tree builder: it does not model the elements a browser closes early
(a `<p>` at a list), so only the exact positions that `forms` releases are relied on.
"""

VOID = frozenset({"br", "input", "link", "meta"})
_TEXT_ONLY = frozenset({"title", "a.skip"})  # by label


def _problem(tag, around, self_closing):
    if self_closing and tag != "path":
        return f"self-closing <{tag}>"
    if around and around[-1][1] in _TEXT_ONLY:
        return f"<{tag}> inside <{around[-1][0]}>"
    around = [t for t, _ in around]
    if "svg" in around and tag != "path":
        return f"<{tag}> inside <svg>"
    if tag == "path" and "svg" not in around:
        return "<path> outside <svg>"
    if tag == "form" and "form" in around:
        return "<form> inside a form"
    return None


class Stack:
    def __init__(self):
        self._open = []  # (tag, label)

    @property
    def position(self):
        """The labels of the open elements, outermost first."""
        return " > ".join(label for _, label in self._open)

    def start(self, tag, label, self_closing):
        """Opens `tag` under `label`; returns what is wrong with it here, or None."""
        problem = _problem(tag, self._open, self_closing)
        if tag not in VOID and not self_closing:
            self._open.append((tag, label))
        return problem

    def end(self, tag):
        """Closes `tag`; returns what is wrong with that, or None."""
        tags = [t for t, _ in self._open]
        if tags[-1:] == [tag]:
            del self._open[-1]
            return None
        if tag in tags:
            del self._open[len(tags) - 1 - tags[::-1].index(tag):]
        return f"</{tag}> does not close the open element"

    def unclosed(self):
        """The innermost element still open, or None."""
        return self._open[-1][0] if self._open else None
