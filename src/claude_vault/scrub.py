"""Redact secret values from command output before it reaches Claude.

Covers the raw value plus common encodings a command might emit by accident:
base64 (standard and URL-safe, padded or not, at every byte alignment so that a
secret embedded in a larger base64 blob is still caught), URL-encoding, hex and
JSON escaping. This is a guard against *accidental* exposure; a command that
deliberately transforms a secret (e.g. reversing it) can get past it, which is
why dangerous commands are gated by rules and humans before they run.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import json
import re
import unicodedata
from urllib.parse import quote, quote_plus

MIN_ENCODED_LEN = 6  # don't redact tiny fragments that would hit random text


def _b64_aligned_fragments(raw: bytes) -> set[str]:
    """Base64 substrings that appear whenever `raw` is embedded at any offset."""
    frags: set[str] = set()
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        for offset in range(3):
            prefix = b"\x00" * offset
            full = enc(prefix + raw).decode()
            # chars influenced by the prefix: ceil(offset*8/6); drop them, plus the
            # tail chars that depend on what follows the secret.
            start = -(-offset * 8 // 6)
            stable_end = ((offset + len(raw)) * 8) // 6
            frag = full[start:stable_end]
            if len(frag) >= MIN_ENCODED_LEN:
                frags.add(frag)
    return frags


def variants(value: str) -> set[str]:
    out = {value}
    raw = value.encode()
    if len(value) < 4:
        return out
    b64 = base64.b64encode(raw).decode()
    ub64 = base64.urlsafe_b64encode(raw).decode()
    out |= {b64, b64.rstrip("="), ub64, ub64.rstrip("=")}
    out |= _b64_aligned_fragments(raw)
    out |= {quote(value, safe=""), quote_plus(value, safe="")}
    h = binascii.hexlify(raw).decode()
    out |= {h, h.upper()}
    for sep in (" ", ":", "-"):
        joined = sep.join(h[i:i + 2] for i in range(0, len(h), 2))
        out |= {joined, joined.upper()}
    out.add(json.dumps(value)[1:-1])
    # deliberate-but-cheap transforms (defense in depth; the real gate is the rules + a human)
    out.add(value[::-1])
    out |= {base64.b32encode(raw).decode(), base64.b32encode(raw).decode().rstrip("=")}
    out.add(codecs.encode(value, "rot13"))
    return {v for v in out if v and (v == value or len(v) >= MIN_ENCODED_LEN)}


# ANSI escape sequences (CSI ... final byte, OSC ... BEL/ST) and invisible format characters (zero-width, bidi
# controls) would let a value be split so that it no longer matches as a substring. They are removed from the
# output before matching; Claude doesn't need terminal colours.
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")


def normalise(text: str) -> str:
    text = _ANSI.sub("", text)
    return "".join(c for c in text if unicodedata.category(c) != "Cf")


class Scrubber:
    def __init__(self, secrets: dict[str, str]):
        pairs: list[tuple[str, str]] = []
        for name, value in secrets.items():
            if not value:
                continue
            for v in variants(value):
                pairs.append((v, name))
        # longest first so a full base64 blob is replaced before its fragments
        self._pairs = sorted(set(pairs), key=lambda p: len(p[0]), reverse=True)
        self.max_len = max((len(p[0]) for p in self._pairs), default=0)
        self.hits = 0  # how many values were redacted so far (a key in output is a warning sign)

    def __call__(self, text: str) -> str:
        text = normalise(text)
        for needle, name in self._pairs:
            if needle in text:
                self.hits += text.count(needle)
                text = text.replace(needle, f"[REDACTED:{name}]")
        return text
