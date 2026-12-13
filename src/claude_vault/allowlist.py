"""Validate per-key command allowlists so a *pattern* can never re-open the door.

Red-team round 3: with a loose pattern such as `curl ... https://api/v1/.*`, curl
itself can leak the key (a second URL gets the same -H header, -K loads a config,
--libcurl writes the header to disk, --trace prints it). So an allowlist must not
be able to admit an *extra argument* beyond what the pattern spells out literally:

  * no `.` (any char), no `\\S`/`\\W`/`\\D`, no negated classes `[^...]`
  * no character class or category that can match whitespace or a quote
  * a repeated class at the *start of a token* must not allow `-` (would admit options)

Literal text (including literal spaces), escaped characters, alternation and
non-whitespace classes such as `[a-zA-Z0-9/?=&_-]+` inside a token are fine.
"""

from __future__ import annotations

import re

try:  # Python 3.11+
    import re._parser as sre_parse  # type: ignore[import-not-found]
    import re._constants as C  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    import sre_parse  # type: ignore[no-redef]
    import sre_constants as C  # type: ignore[no-redef]

_BAD_CHARS = set(" \t\n\r\f\v'\"")
SAFE_EXAMPLE = r'curl -sS -H "Authorization: Bearer \$OPENAI_API_KEY" https://api\.openai\.com/v1/[a-z0-9/_-]+'


def _class_chars(items) -> tuple[set[int], bool]:
    """Code points a class can match, plus whether it uses a category (\\w, \\d...)."""
    chars: set[int] = set()
    category = False
    for op, av in items:
        if op is C.LITERAL:
            chars.add(av)
        elif op is C.RANGE:
            lo, hi = av
            if hi - lo > 2000:
                category = True
            chars.update(range(lo, hi + 1))
        elif op is C.CATEGORY:
            category = True
            if av in (C.CATEGORY_SPACE, C.CATEGORY_NOT_SPACE, C.CATEGORY_NOT_WORD, C.CATEGORY_NOT_DIGIT):
                chars.update(ord(c) for c in _BAD_CHARS)
        elif op is C.NEGATE:
            chars.update(ord(c) for c in _BAD_CHARS)
    return chars, category


def problems(pattern: str) -> list[str]:
    if not pattern:
        return []
    try:
        tree = sre_parse.parse(pattern)
    except re.error as e:
        return [f"invalid regex: {e}"]
    found: list[str] = []

    def walk(seq, at_token_start: bool) -> bool:
        """Returns whether the position after `seq` is a token start."""
        for op, av in seq:
            if op is C.LITERAL:
                at_token_start = chr(av) == " "
            elif op is C.NOT_LITERAL or op is C.ANY:
                found.append("uses '.' or a negated character, which can match spaces (escape dots as \\.)")
                at_token_start = False
            elif op is C.IN:
                chars, _ = _class_chars(av)
                if chars & {ord(c) for c in _BAD_CHARS}:
                    found.append("has a character class that can match spaces or quotes (that would admit extra arguments)")
                if at_token_start and ord("-") in chars:
                    found.append("a token may start with '-', which would admit extra options")
                at_token_start = False
            elif op is C.CATEGORY:
                if av in (C.CATEGORY_SPACE, C.CATEGORY_NOT_SPACE, C.CATEGORY_NOT_WORD, C.CATEGORY_NOT_DIGIT):
                    found.append("uses \\s, \\S, \\W or \\D, which can match spaces")
                at_token_start = False
            elif op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)):
                _, _, sub = av
                at_token_start = walk(sub, at_token_start)
            elif op is C.SUBPATTERN:
                at_token_start = walk(av[-1], at_token_start)
            elif op is C.BRANCH:
                ends = [walk(b, at_token_start) for b in av[1]]
                at_token_start = any(ends)
            elif op is C.AT:
                pass
            elif op in (C.ASSERT, C.ASSERT_NOT, C.GROUPREF, getattr(C, "GROUPREF_EXISTS", None)):
                found.append("uses lookarounds or backreferences (not supported in allowlists)")
            else:
                found.append(f"uses an unsupported regex feature ({op})")
        return at_token_start

    walk(tree, True)
    return sorted(set(found))
