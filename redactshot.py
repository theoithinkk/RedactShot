"""RedactShot: a region screenshot tool that blacks out credentials before the image leaves memory.

Press Ctrl+Shift+S (and, unless --keep-os-shortcuts is given, Win+Shift+S or PrintScreen),
drag a region or click a window, and RedactShot finds sensitive text with on-device Windows OCR.
A review window shows the result exactly as it will be exported; adjust the boxes, then copy or
save. Shift+PrintScreen captures the last region again.
"""
import asyncio
import ctypes
import difflib
import io
import ipaddress
import json
import logging
import math
import os
import queue
import re
import string
import struct
import sys
import threading
import time
import tkinter as tk
import unicodedata
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import colorchooser, filedialog
from urllib.parse import unquote

import pywintypes
import win32clipboard
from PIL import Image, ImageChops, ImageColor, ImageDraw, ImageEnhance, ImageGrab, ImageOps, ImageTk

APP_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "RedactShot"
TERMS_FILE = APP_DIR / "terms.txt"
SETTINGS_FILE = APP_DIR / "settings.json"
ERROR_LOG = APP_DIR / "error.log"
DEFAULT_SAVE_DIR = Path.home() / "Pictures" / "RedactShot"

log = logging.getLogger("redactshot")


# --------------------------------------------------------------------------- detection
# Everything in this section is pure: OCR words in, boxes out. That keeps the rules testable
# without OCR, and it is the part worth reading first.
#
# A line is a list of words; a word is (text, (x, y, w, h)) in pixels of the captured crop.
# Whole OCR words are redacted, never slices of a word, so a partly wrong match still
# covers the full value.

PAD = 3  # pixels of margin around each word box, so anti-aliased glyph edges are covered

LABELS = (
    "access key id", "secret access key", "session token", "account id", "account number",
    "canonical user id", "root user email", "email address", "phone number", "mfa device",
    "account name", "public ipv4",  # OCR sometimes drops an IP's dots; the label still finds it
)
# Generic labels such as "access key" or "password" are left out on purpose: they also
# appear on buttons ("Create access key"), and the word after a button is not a secret.
_LABEL_RES = [(label, re.compile(r"\b" + r"\s+".join(label.split()) + r"\b", re.IGNORECASE))
              for label in LABELS]

# OCR often reads I as l or |. Access key IDs are uppercase, so match them on an uppercased copy.
_KEY_CASE = str.maketrans(string.ascii_lowercase + "|", string.ascii_uppercase + "I")
# Letters OCR confuses with digits; only applied inside runs that are mostly digits.
_DIGIT_LOOKALIKES = str.maketrans("OoIl|SB", "0011158")
# Slashed zeros (monospace and console fonts) come out of OCR as these; always a zero on screen.
# A global swap, so a real Danish or Norwegian letter O-slash also becomes 0; restrict it to
# digit runs if that ever matters.
_SLASHED_ZERO = str.maketrans("\u00d8\u00f8\u2205\u2300", "0000")

_SEP = r"(?:\s?[-\u2010-\u2015]\s?|\s)?"  # 4-4-4 grouping: hyphen (OCR may space it) or space
_PHONE_RE = re.compile(
    r"(?<![\w+])(?:"
    r"\+\d{1,3}(?:[\s.-]?\(?\d{1,4}\)?){2,5}"  # international: requires the leading +
    r"|\(\d{3}\)\s?\d{3}[\s.-]\d{4}"           # (206) 555-0100
    r"|\d{3}[.-]\d{3}[.-]\d{4}"                # 206-555-0100; dates are 4-2-2 so never match
    r")(?!\w)")
_TOKEN_RE = re.compile(r"[A-Za-z0-9/+=]{16,}")
_EDGE_PUNCT_RE = re.compile(r"^[^A-Za-z0-9/+=]+|[^A-Za-z0-9/+=]+$")
# Where a value starts inside a word: KEY=value, or "key":"value" in JSON without spaces.
_ASSIGN_RE = re.compile(r"=|[\"'\u201c\u201d]:")
_CAP_WORD_RE = re.compile(r"[A-Z][a-z]{2,}")
_ACRONYM_RE = re.compile(r"[A-Z0-9]{0,4}")


def _is_public_ip(text):
    """Public addresses only: private VPC ranges, loopback and 0.0.0.0 stay readable."""
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def _phone_length_ok(text):
    return 8 <= sum(c.isdigit() for c in text) <= 15


# (reason, regex, which copy of the line text it runs on, extra check on the matched text)
PATTERNS = (
    ("AWS access key ID",
     re.compile(r"(?<![A-Z0-9])(?:A[KS][IL1]A|A[IL1]DA|AR[O0]A|A[IL1]PA|ANPA|ANVA|AGPA|ABIA|ACCA)"
                r"[A-Z0-9]{12,20}(?![A-Z0-9])"),  # 16 after the prefix; OCR can add or drop some
     "upper", None),
    ("AWS account ID", re.compile(rf"(?<!\d)\d{{4}}{_SEP}\d{{4}}{_SEP}\d{{4}}(?!\d)"), "digits", None),
    # OCR sometimes reads "rn" as "m", hence "am:aws", or drops "aws:iam" and leaves the colons and
    # the account ID. The ARN runs until the colons stop.
    ("ARN", re.compile(r"(?i)\b(?:arn|am)\s?:\s?(?:aws[\w-]*|(?=[\s:]*\d{12}))(?:\s?:\s?[^\s:]*)*"),
     "raw", None),
    ("email address", re.compile(r"[\w.+%-]+\s?@\s?[\w-]+(?:\s?\.[\w-]+)*"), "raw", None),
    ("public IP address", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)"), "raw", _is_public_ip),
    ("phone number", _PHONE_RE, "raw", _phone_length_ok),
    ("key fingerprint",
     re.compile(r"(?i)(?<![0-9a-f:])[0-9a-f]{2}(?:\s?:\s?[0-9a-f]{2}){7,}(?![0-9a-f])"), "raw", None),
)

# Tokens that announce themselves with a fixed prefix: (reason, prefix, usual length after the prefix, or 0 if it
# varies). Only the prefix is a regex; _token_hits() follows the rest, because OCR splits long tokens into words
# and drops underscores ("github pat 11AB..."), and terminals wrap them.
TOKENS = tuple((reason, re.compile(prefix), length) for reason, prefix, length in (
    # Installation tokens (ghs_) are either 36 characters or, since 2026, an ID and a JWT; the JWT rule finds those.
    ("GitHub token", r"(?<![A-Za-z0-9])gh[pousr](?:\s?[_-]\s?|\s(?=[A-Za-z0-9]{20})|(?=[A-Za-z0-9]{28}))", 36),
    ("GitHub token", r"(?<![A-Za-z0-9])g[iIl1|]thub(?:[_-]\s?pat[_\s-]?|\s?pat(?:_|\s?(?=[A-Za-z0-9]{20})))", 82),
    ("Slack token", r"(?<![A-Za-z0-9])(?:xox[a-z]|xapp|xwfp)\s?[-\u2010-\u2015]\s?", 0),
    ("Slack token", r"(?<!\d)\d{6,13}-\d{10,13}-(?=[A-Za-z0-9]{10})", 0),  # its middle, when OCR lost the prefix
    ("Slack webhook URL", r"hooks\s?\.\s?s[lI1i]ack\s?\.\s?co(?:m|rn)\s?/\s?", 50),
    ("Google API key", r"(?<![A-Za-z0-9])A[Iil1|]za", 35),
    ("Google API key", r"(?<![A-Za-z0-9])AQ\s?\.?\s?Ab", 0),
    ("Google client secret", r"(?<![A-Za-z0-9])G[O0]CS[P?]X\s?[-\u2010-\u2015]\s?", 28),
    ("Google access token", r"(?<![A-Za-z0-9])ya29\s?[.,]\s?", 0),
    ("Azure access key", r"(?i)AccountKey[\"']?\s?[=:]\s?[\"']?", 88),
    ("Azure access key", r"(?i)SharedAccessKey[\"']?\s?[=:]\s?[\"']?", 44),
    ("Azure SAS signature", r"(?i)[?&;]\s?sig\s?=\s?|(?<!\w)sig=(?=[\w%+/]{30})", 52),
    # The tilde separates this from a UUID, so it has to be there unless OCR kept the Q.
    ("Azure client secret", r"(?<![\w~.-])[\w~.-]{3}[0-9SB](?:[QO0]\s?~|Q\s?[-\u02dc])", 34),
    ("JSON web token", r"(?<![A-Za-z0-9])ey[JjIl1]", 0),
))


def _fix_digits(text):
    """Undo OCR letter-for-digit swaps inside mostly-digit runs (1234567B9O12 -> 123456789012).

    The output has the same length as the input, so match offsets still line up with words.
    """
    def fix(match):
        run = match.group()
        mostly_digits = len(run) >= 4 and sum(c.isdigit() for c in run) >= 0.6 * len(run)
        return run.translate(_DIGIT_LOOKALIKES) if mostly_digits else run
    return re.sub(r"[A-Za-z0-9|]+", fix, text)


def _join(words):
    """Join a line's words with single spaces and remember each word's character span."""
    spans, pos = [], 0
    for text, _ in words:
        spans.append((pos, pos + len(text)))
        pos += len(text) + 1
    return " ".join(text for text, _ in words), spans


def _words_in(spans, start, end):
    """First and last index of the words a character range touches."""
    touched = [i for i, (s, e) in enumerate(spans) if s < end and e > start]
    return touched[0], touched[-1]


def _camel_name(token):
    """True for policy and role names like AmazonEC2FullAccess: capitalised words plus short
    acronyms. Random keys essentially never decompose this way."""
    words = _CAP_WORD_RE.findall(token)
    rest = _CAP_WORD_RE.split(token)
    return (len(words) >= 2 and sum(map(len, words)) >= 0.6 * len(token)
            and all(_ACRONYM_RE.fullmatch(piece) for piece in rest))


def _looks_like_secret(token):
    """Secret keys, session tokens and hex IDs, but not ordinary words, paths or policy names."""
    upper = sum(c.isupper() for c in token)
    lower = sum(c.islower() for c in token)
    digits = sum(c.isdigit() for c in token)
    if not upper and not lower:
        return False  # pure numbers are the account-ID and phone rules' business
    if "/" in token and not (upper and lower):
        return False  # a lowercase path, not base64
    if not digits and (upper < 2 or lower < 2):
        return False  # one long word; a digit-free key fragment still mixes case heavily
    return not _camel_name(token)


def _changes(text):
    """How often neighbouring letters and digits differ in kind (upper, lower, digit), from 0 to 1.
    Random base62 text averages 0.62; words, dates and IDs like "lab-2026" stay under 0.2, CamelCase under 0.4."""
    kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in text if c.isalnum()]
    return sum(a != b for a, b in zip(kinds, kinds[1:])) / max(2, len(kinds))


def _random(text):
    return _changes(text) >= 0.3 and not _camel_name(text)


def _scrambled(text):
    """A long random token with hyphens, dots or underscores in it. OCR often loses or misreads the prefix that
    names a token's type, and this is what is left. UUIDs and resource IDs have only one letter case."""
    return (sum(map(str.isalnum, text)) >= 20 and any(map(str.isdigit, text)) and any(map(str.isupper, text))
            and any(map(str.islower, text)) and _changes(text) >= 0.45)


# Issuer ranges with the lengths they use: Visa, Mastercard, American Express, Diners, JCB, Discover, UnionPay, Maestro.
_ISSUER_RE = re.compile(
    r"4\d{12}(?:\d{3}){0,2}|(?:5[1-5]\d\d|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)\d{12}|3[47]\d{13}"
    r"|3(?:0[0-5]|[689]\d)\d{11}|35(?:2[89]|[3-8]\d)\d{12}|6(?:011|4[4-9]\d|5\d\d|2\d\d)\d{12}(?:\d{3})?"
    r"|(?:5018|5020|5038|5893|6304|6759|676[1-3])\d{9,15}")
_CARD_RE = re.compile(rf"(?<![\w.])(?=(\d(?:{_SEP}\d){{12,18}}))")
_CARD_GROUPS_RE = re.compile(r"\d{4}(\D+)\d{4}\1\d{4}\1\d{4}|\d{4}(\D+)\d{6}\2\d{5}")


def _luhn(digits):
    total = sum(map(int, digits[-1::-2])) + sum(sum(divmod(2 * int(d), 10)) for d in digits[-2::-2])
    return total % 10 == 0


def _card_spans(text):
    """Character spans of payment card numbers.

    A bare run of digits must pass the Luhn check, or one number in ten that starts like a card would match.
    Digits printed in a card's own groups (4-4-4-4, or 4-6-5 for American Express) do not have to: one digit
    misread by OCR breaks the check, and little else is written that way.
    """
    for match in _CARD_RE.finditer(text):
        at = [match.start() + i for i, c in enumerate(match.group(1)) if c.isdigit()]
        for count in range(len(at), 12, -1):
            start, end = at[0], at[count - 1] + 1
            digits = "".join(text[i] for i in at[:count])
            if (not re.match(r"\w", text[end:]) and _ISSUER_RE.fullmatch(digits)
                    and (_luhn(digits) or _CARD_GROUPS_RE.fullmatch(text[start:end]))):
                yield start, end
                break


def _pattern_hits(words):
    """Regex rules over the joined line, so a match OCR split into several words hits them all."""
    raw, spans = _join(words)
    variants = {"raw": raw, "upper": raw.translate(_KEY_CASE), "digits": _fix_digits(raw)}
    for reason, regex, variant, check in PATTERNS:
        for match in regex.finditer(variants[variant]):
            if check is None or check(match.group()):
                a, b = _words_in(spans, match.start(), match.end())
                yield a, b, reason
                if reason == "ARN":
                    # ARNs never contain spaces, so words after one in the same cell are an ARN
                    # that OCR split (seen live: an MFA device name's tail stayed readable).
                    # A separate box, so it can be turned off on its own.
                    end = _run_end(words, b, words[b][1][3])
                    if end > b:
                        yield b + 1, end, "rest of a split ARN"
    for start, end in _card_spans(variants["digits"]):
        yield (*_words_in(spans, start, end), "payment card number")
    for i, (text, _) in enumerate(words):
        # The whole word, or the value in KEY=value, must be key-like. Hyphenated resource IDs
        # (i-0abc..., vol-...) are not secrets and are everywhere in console screenshots, so they stay readable.
        parts = [text] if "://" in text else [text, *_ASSIGN_RE.split(text)]
        tokens = [_EDGE_PUNCT_RE.sub("", part) for part in parts]
        if (any(_TOKEN_RE.fullmatch(token) and _looks_like_secret(token) for token in tokens)
                or any(map(_scrambled, tokens[1:]))):
            yield i, i, "secret key or token"


def _norm(text):
    """Comparison form for user terms: lowercase, digits fixed, only letters, digits, @ and dot."""
    return re.sub(r"[^a-z0-9@.]", "", _fix_digits(text).lower())


def _term_hits(words, terms):
    """Windows of 1-5 consecutive words that contain a user term or nearly equal it."""
    norms = [_norm(text) for text, _ in words]
    candidates = []
    for term in filter(None, map(_norm, terms)):
        for i in range(len(words)):
            for j in range(i, min(i + 5, len(words))):
                window = "".join(norms[i:j + 1])
                if len(term) < 4:
                    score = float(i == j and window == term)  # short terms: whole words only
                elif term in window:
                    score = 1.0
                else:
                    matcher = difflib.SequenceMatcher(None, window, term)
                    score = matcher.ratio() if matcher.real_quick_ratio() >= 0.85 else 0.0
                if score >= 0.85:
                    candidates.append((-score, j - i, i, j))
    # Best and tightest windows first, so a neighbouring word is not dragged into the box.
    taken, hits = set(), []
    for _, _, i, j in sorted(candidates):
        if taken.isdisjoint(range(i, j + 1)):
            taken.update(range(i, j + 1))
            hits.append((i, j))
    return hits


def _gap(a, b):
    return b[1][0] - (a[1][0] + a[1][2])


def _run_end(words, start, height):
    """Last index of the run of words from `start`; a gap over 3 text heights is a column break."""
    end = start
    while end + 1 < len(words) and _gap(words[end], words[end + 1]) <= 3 * height:
        end += 1
    return end


def _run_start(words, end, height):
    """First index of the run of words that ends at `end` (the mirror of _run_end)."""
    start = end
    while start > 0 and _gap(words[start - 1], words[start]) <= 3 * height:
        start -= 1
    return start


def _is_field_label(words, first, last, height):
    """A label heads a field ("Account ID", "AWS account ID:"). The same words inside a sentence
    ("...code from an MFA device. Each user can...") are prose, and what follows is not a value."""
    starts_field = first - _run_start(words, first, height) <= 2
    ends_sentence = words[last][0].endswith((".", ",", ";", "?", "!"))
    return starts_field and not ends_sentence


def _label_hits(lines):
    """Values beside a field label: right of it on the same OCR line, else on the line below."""
    for li, words in enumerate(lines):
        text, spans = _join(words)
        for label, regex in _LABEL_RES:
            for match in regex.finditer(text):
                first, last = _words_in(spans, match.start(), match.end())
                reason = f"value of '{label}'"
                rects = [rect for _, rect in words[first:last + 1]]
                top = min(r[1] for r in rects)
                height = max(r[3] for r in rects)
                left, right = min(r[0] for r in rects), max(r[0] + r[2] for r in rects)
                if not _is_field_label(words, first, last, height):
                    continue

                if re.match(r"\W*[=:]\W*\w", text[match.end():spans[last][1]]):
                    # KEY=value: the value starts inside the label's own last word. Seen with terminal text,
                    # where OCR reads the underscores of AWS_SECRET_ACCESS_KEY=... as spaces.
                    yield li, last, _run_end(words, last, height), reason
                    continue

                if last + 1 < len(words) and _gap(words[last], words[last + 1]) <= 3 * height:
                    yield li, last + 1, _run_end(words, last + 1, height), reason
                    continue

                def overlaps(word):
                    return word[1][0] < right and word[1][0] + word[1][2] > left

                below = []
                for lj, other in enumerate(lines):
                    other_top = min((r[1] for _, r in other), default=None)
                    if (other_top is not None and top + 0.5 * height <= other_top <= top + 2.5 * height
                            and any(map(overlaps, other))):
                        below.append((other_top, lj))
                if below:
                    lj = min(below)[1]
                    other, i = lines[lj], 0
                    while i < len(other):
                        j = _run_end(other, i, height)
                        if any(map(overlaps, other[i:j + 1])):
                            yield lj, i, j, reason
                        i = j + 1


def _rect(words):
    """Bounding box (x0, y0, x1, y1) of some words."""
    return (min(r[0] for _, r in words), min(r[1] for _, r in words),
            max(r[0] + r[2] for _, r in words), max(r[1] + r[3] for _, r in words))


def _runs(lines):
    """Every run of words without a column break, top to bottom, as (line, first word, last word, rect)."""
    runs = []
    for li, words in enumerate(lines):
        height, i = max((r[3] for _, r in words), default=0), 0
        while i < len(words):
            j = _run_end(words, i, height)
            runs.append((li, i, j, _rect(words[i:j + 1])))
            i = j + 1
    return sorted(runs, key=lambda run: run[3][1])


def _follow(words, last, got, length):
    """Last word of a token OCR split into several, given how many characters its first words hold.

    With a known length, take what is needed to fill it, whatever it looks like. Without one, take the
    words that look random, stepping over a single piece that does not ("... Kj8 done x9Qr2LmZ41pT ...").
    """
    def random_word(i, size=1):
        return i < len(words) and len(words[i][0]) >= size and _random(words[i][0])
    while last + 1 < len(words) and _gap(words[last], words[last + 1]) <= words[last][1][3]:
        more = got < length if random_word(last + 1) else got < 0.85 * length or (
            not length and random_word(last + 2, 12) and _gap(*words[last + 1:last + 3]) <= words[last][1][3])
        if not more and (length or not random_word(last + 1)):
            break
        last += 1
        got += len(words[last][0])
    return last, got


def _token_hits(lines, runs):
    """Tokens with a known prefix: the rest of the token on its line, then the lines it wraps onto."""
    for li, words in enumerate(lines):
        text, spans = _join(words)
        for reason, regex, length in TOKENS:
            for match in regex.finditer(text):
                first, last = _words_in(spans, match.start(), match.end())
                rest = text[match.end():spans[last][1]]
                if len(rest) < 8:  # OCR split right after the prefix
                    for text_after, _ in words[last + 1:last + 3]:
                        if len(rest) < 12:
                            last += 1
                            rest += text_after
                    if len(rest) < 12 or not _random(rest):
                        continue
                # The prefix alone is prose ("tokens start with ghp_"), and so is a placeholder (ghp_xxxxxxxx).
                if not (any(map(str.isdigit, rest)) or _random(rest)):
                    continue
                last, got = _follow(words, last, len(rest), length)
                yield li, first, last, reason
                if not length or got < 0.9 * length:
                    for lj, a, b in _wrapped(lines, runs, li, first, last):
                        yield lj, a, b, reason


def _wrapped(lines, runs, li, first, last):
    """The following lines, if a token runs to the end of its line and they look like the rest of it.

    A continuation starts where the token, its cell or its line starts, and is one unbroken random-looking
    word. Text that merely follows a complete token fails that, and so does a last fragment of plain
    letters ("done"), which stays readable.
    """
    words = lines[li]
    height = max(r[3] for _, r in words)
    if last < len(words) - 1 and _gap(words[last], words[last + 1]) <= 3 * height:
        return
    starts = {words[i][1][0] for i in (0, _run_start(words, first, height), first)}
    top, edge = _rect(words[first:last + 1])[1:3]
    for lj, a, b, (x0, y0, _, _) in runs:
        if y0 <= top + 0.5 * height or min(abs(x0 - x) for x in starts) > height:
            continue
        word = lines[lj][a][0]
        if y0 > top + 2.5 * height or not _random(word) or (len(word) < 8 and a != b):
            return
        end, _ = _follow(lines[lj], a, len(word), 0)
        yield lj, a, end
        if _rect(lines[lj][a:end + 1])[2] < edge - 4 * height:
            return  # well short of the edge: the last line
        top = y0


# Upper case only, so prose about a "begin private key" line stays readable. Certificates and public keys do not match.
_PEM_BEGIN_RE = re.compile(r"BEG[I1l|]N(?:\s?[A-Z0-9]+){0,3}?\s?PR[A-Z1l|]{1,3}ATE"
                           r"|^(?!.*\bEND\b).*PR[A-Z1l|]{1,3}ATE\s?KEY(?:\s?BLOCK)?\s?[-\u2010-\u2015]")
_PEM_END_RE = re.compile(r"END(?:\s?[A-Z0-9]+){0,3}?\s?PR[A-Z1l|]{1,3}ATE")
_ANY_END_RE = re.compile(_PEM_END_RE.pattern + r"|[-\u2010-\u2015]\s?END\b")


def _pem_blocks(lines, runs):
    """Private key blocks as lists of runs, from the BEGIN to the END line, whatever the lines between look like.

    If the other marker is outside the crop, cover the lines that follow without a blank line, up to the last
    one that looks like key material. The same upwards from an END line whose BEGIN is cut off.
    """
    texts = [" ".join(text for text, _ in lines[li][a:b + 1]) for li, a, b, _ in runs]
    done = set()
    for step, marker, other in ((1, _PEM_BEGIN_RE, _ANY_END_RE), (-1, _PEM_END_RE, _PEM_BEGIN_RE)):
        for at, text in enumerate(texts):
            if at in done or not marker.search(text):
                continue
            block, sure, closed = [at], 1, bool(other.search(text))  # the first `sure` lines are key material
            left, top, right, bottom = runs[at][3]
            height, near, tail = bottom - top, True, False
            i = at + step
            while not closed and 0 <= i < len(runs):
                x0, y0, x1, y1 = runs[i][3]
                if x0 < right and x1 > left and (y0 - top) * step > 0.3 * height:
                    if marker.search(texts[i]) or step > 0 and "BEGIN" in texts[i]:
                        break  # another block starts before this one ended
                    near = near and (y0 - bottom if step > 0 else top - y1) <= 3 * height
                    block.append(i)
                    closed = bool(other.search(texts[i]))
                    long = len(texts[i]) >= 16
                    unbroken = max(map(len, texts[i].split())) >= 40  # such as a line of nothing but "A"
                    if near and (unbroken or _random(texts[i]) if long else tail):  # tail: a key's short last line
                        sure = len(block)
                    tail = near and long and sure == len(block)
                    left, right, top, bottom = min(left, x0), max(right, x1), y0, y1
                i += step
            block = block if closed else block[:sure]
            done.update(block)
            yield [runs[i] for i in block]


def _boxes_for(lines, hits, size):
    """One padded, clamped box per run of hit words; overlapping hits on a line become one box."""
    merged = []
    for li, a, b, reason in sorted(hits):
        if merged and merged[-1][0] == li and a <= merged[-1][2]:
            _, a0, b0, reasons = merged[-1]
            merged[-1] = (li, a0, max(b, b0), reasons | {reason})
        else:
            merged.append((li, a, b, {reason}))
    return [(_padded(_rect(lines[li][a:b + 1]), size), ", ".join(sorted(reasons))) for li, a, b, reasons in merged]


def _padded(rect, size):
    x0, y0, x1, y1 = rect
    return (max(0, math.floor(x0 - PAD)), max(0, math.floor(y0 - PAD)),
            min(size[0] - 1, math.ceil(x1 + PAD)), min(size[1] - 1, math.ceil(y1 + PAD)))


def detect(lines, size, terms=()):
    """Find sensitive text in OCR output.

    lines: OCR lines, each a list of (text, (x, y, w, h)) words in image pixels.
    size: (width, height) of the image, used to clamp the padded boxes.
    terms: user terms from terms.txt.
    Returns [((x0, y0, x1, y1), reason)] with inclusive pixel corners.
    """
    labelled = list(_label_hits(lines))
    # A value found through its label is secret wherever else it appears in the frame: the
    # account name under "Account name" also sits in the top-right account menu, unlabelled.
    found = [" ".join(text for text, _ in lines[li][a:b + 1]) for li, a, b, _ in labelled]
    found = [value for value in found if len(_norm(value)) >= 4]  # short values match too much
    runs = _runs(lines)
    hits, blocks = [*labelled, *_token_hits(lines, runs)], []
    for block in _pem_blocks(lines, runs):
        hits += [(li, a, b, "private key") for li, a, b, _ in block]
        # One box over the block as well, for lines of the key that the engine did not read at all.
        x0, y0, x1, y1 = zip(*(rect for *_, rect in block))
        blocks.append((_padded((min(x0), min(y0), max(x1), max(y1)), size), "private key"))
    for li, words in enumerate(lines):
        hits += [(li, a, b, reason) for a, b, reason in _pattern_hits(words)]
        hits += [(li, a, b, "user term") for a, b in _term_hits(words, terms)]
        hits += [(li, a, b, "same value as a labelled field") for a, b in _term_hits(words, found)]
    return blocks + _boxes_for(lines, hits, size)


def _overlap(a, b):
    """Intersection area as a fraction of the smaller box."""
    w = min(a[2], b[2]) - max(a[0], b[0])
    h = min(a[3], b[3]) - max(a[1], b[1])
    if w <= 0 or h <= 0:
        return 0.0
    smaller = min((a[2] - a[0]) * (a[3] - a[1]), (b[2] - b[0]) * (b[3] - b[1]))
    return w * h / max(1, smaller)


def merge_boxes(boxes):
    """Fold together boxes that mostly overlap, which is the same text found at two OCR scales."""
    out = []
    for rect, reason in boxes:
        for i, (other, other_reason) in enumerate(out):
            if _overlap(rect, other) >= 0.5:
                union = (min(rect[0], other[0]), min(rect[1], other[1]),
                         max(rect[2], other[2]), max(rect[3], other[3]))
                reasons = set(other_reason.split(", ")) | set(reason.split(", "))
                out[i] = (union, ", ".join(sorted(reasons)))
                break
        else:
            out.append((rect, reason))
    return out


# ---- QR codes
# A code is a (payload, (x, y, w, h)) word, like OCR text. The payload is untrusted: it is only ever
# shown as text, never opened, and never logged.

UNREADABLE = "[unreadable QR code]"  # stands in for the payload
UNREADABLE_REASON = "QR code that could not be read"

# Named secrets: ?token=..., "password": "...". Unlike on a page, there are no buttons to confuse these with.
_NAMED_SECRET_RE = re.compile(
    r"(?i)(?:token|secret|passw(?:or)?d|pwd|passcode|(?:api|access|private)[-_ ]?key|signature|credential"
    r"|session[-_]?id|(?<![a-z])(?:sig|auth|otp))s?[\"']?\s*[=:]\s*[\"']?[^\s\"'&;,]")
_WIFI_PASSWORD_RE = re.compile(r"(?i)WIFI:(?:.*;)?P:[^;]")
_URL_BEFORE_QUERY_RE = re.compile(r"\w+://[^\s?#]*")


def clean_payload(text):
    """One line of visible text. Bidi overrides and zero-width characters could make a link look like
    a different one, so they are removed; line breaks and other control characters become spaces."""
    kinds = ((char, unicodedata.category(char)) for char in text)
    return " ".join("".join(" " if kind == "Cc" else char for char, kind in kinds
                            if kind == "Cc" or kind[0] != "C").split())


def qr_reasons(payload, terms=()):
    """Why a cleaned payload must be hidden; empty for an ordinary link."""
    reasons = set()
    # Twice, because a link carried inside another link is encoded twice.
    for text in {payload, clean_payload(unquote(unquote(payload)))}:
        if "otpauth" in text.lower():
            reasons.add("MFA seed")
        if _WIFI_PASSWORD_RE.search(text):
            reasons.add("Wi-Fi password")
        if _NAMED_SECRET_RE.search(text):
            reasons.add("password or token")
        words = [(word, (i, 0, 1, 1)) for i, word in enumerate(text.split())]
        for _, reason in detect([words], (len(words) + 1, 2), terms):
            reasons.update(reason.split(", "))
        if _term_hits([(part, None) for part in re.split(r"[\W_]+", text)], terms):
            reasons.add("user term")
        # Random-looking values, but not in a link's path: a form or document link has a long ID there.
        for token in re.findall(r"[A-Za-z0-9]{16,}", _URL_BEFORE_QUERY_RE.sub(" ", text)):
            if _looks_like_secret(token) and not re.fullmatch(r"[A-Za-z]+\d{4}", token):  # autumnfestival2026
                reasons.add("secret key or token")
    return reasons


def detect_qr(codes, size, terms=()):
    """A box over the whole code for every payload that must be hidden, in the format of detect().
    A code that could not be read may hold anything, so it is hidden too."""
    boxes = []
    for code in codes:
        reasons = ([UNREADABLE_REASON] if code[0] == UNREADABLE
                   else [f"{reason} in QR code" for reason in qr_reasons(code[0], terms)])
        if reasons:
            boxes += _boxes_for([[code]], [(0, 0, 0, reason) for reason in reasons], size)
    return boxes


def add_qr_lines(lines, codes):
    """Lines for the Text view with each code's payload as its own line, instead of the stray
    characters OCR reads in its squares."""
    def in_code(rect):
        cx, cy = rect[0] + rect[2] / 2, rect[1] + rect[3] / 2
        return any(x <= cx <= x + w and y <= cy <= y + h for _, (x, y, w, h) in codes)
    kept = ([word for word in words if not in_code(word[1])] for words in lines)
    return [words for words in kept if words] + [[code] for code in codes]


# ---- repairing OCR output before the rules see it

def _join_row(a, b):
    """Lines a and b as one line if they are pieces of the same row, else None."""
    (_, (_, y_a, _, h_a)), (_, (_, y_b, _, h_b)) = a[0], b[0]
    if abs(y_a - y_b) > 2 * max(h_a, h_b):
        return None  # nowhere near; this quick test keeps a full-screen crop fast
    height = max(r[3] for _, r in a + b)
    mid_a, mid_b = (min(r[1] for _, r in ws) + max(r[1] + r[3] for _, r in ws) for ws in (a, b))
    if abs(mid_a - mid_b) > height:  # sums of top and bottom, so this is half a height
        return None
    row = sorted([(word, 0) for word in a] + [(word, 1) for word in b], key=lambda item: item[0][1][0])
    seams = [_gap(p, q) for (p, from_p), (q, from_q) in zip(row, row[1:]) if from_p != from_q]
    # Not on top of each other, and close enough that this is not the next column.
    return [word for word, _ in row] if min(seams) > -0.3 * height and min(seams) <= height else None


def join_rows(lines):
    """Undo the engine's false breaks: one row returned as several lines, one word as several words.

    In a dense table it can return "3251-7158" and "1414-" as separate lines, and no rule matches half
    an account ID.
    """
    rows = []
    for words in filter(None, lines):
        at = len(rows)
        for i in range(len(rows) - 1, -1, -1):
            joined = _join_row(rows[i], words)
            if joined:
                words, at = joined, i
                del rows[i]
        rows.insert(at, words)  # where its first piece was, to keep the engine's reading order
    out = []
    for words in rows:
        char_w = sum(r[2] for _, r in words) / max(1, sum(len(text) for text, _ in words))
        glued = words[:1]
        for word in words[1:]:
            # Real spaces measured 0.34 of a character or wider in every font tested.
            if _gap(glued[-1], word) < 0.3 * char_w:
                (text, (x, y, w, h)), (more, (x2, y2, w2, h2)) = glued[-1], word
                top, bottom = min(y, y2), max(y + h, y2 + h2)
                glued[-1] = (text + more, (x, top, max(x + w, x2 + w2) - x, bottom - top))
            else:
                glued.append(word)
        out.append(glued)
    return out


def fill_gaps(lines, others, size):
    """Add words that other OCR runs read where this run read nothing."""
    out = list(lines)
    taken = Image.new("1", size)
    draw = ImageDraw.Draw(taken)
    for words in lines:
        for _, (x, y, w, h) in words:
            draw.rectangle((x, y, x + w, y + h), fill=1)
    for other in others:
        for words in other:
            new = []
            for text, (x, y, w, h) in words:  # the middle half of the height: rows sit close together
                middle = (int(x), int(y + h / 4), int(x + w) + 1, int(y + 3 * h / 4) + 1)
                if not taken.crop(middle).getbbox():
                    new.append((text, (x, y, w, h)))
            if new:
                for _, (x, y, w, h) in new:
                    draw.rectangle((x, y, x + w, y + h), fill=1)
                top = new[0][1][1]
                below = (i for i, ws in enumerate(out) if ws[0][1][1] > top)
                out.insert(next(below, len(out)), new)
    return join_rows(out)


def ocr_text(lines, rects):
    """The OCR text, one line per OCR line, with every word under a redaction box replaced.

    A run of hidden words becomes one '[redacted]', so the text does not leak their count or length.
    """
    out = []
    for words in lines:
        parts = []
        for text, (x, y, w, h) in words:
            cx, cy = x + w / 2, y + h / 2
            if any(r[0] <= cx <= r[2] and r[1] <= cy <= r[3] for r in rects):
                if parts[-1:] != ["[redacted]"]:
                    parts.append("[redacted]")
            else:
                parts.append(text)
        out.append(" ".join(parts))
    return "\n".join(out)


# --------------------------------------------------------------------------- OCR
# Windows.Media.Ocr runs on the device. A cloud OCR API would mean uploading an unredacted
# root-console screenshot to a third party, which is the leak this tool exists to prevent.

def _ocr_engine():
    from winrt.windows.globalization import Language
    from winrt.windows.media.ocr import OcrEngine
    engine = OcrEngine.try_create_from_user_profile_languages()
    if engine is None:  # the profile languages may have no OCR pack installed
        engine = OcrEngine.try_create_from_language(Language("en-US"))
    if engine is None:
        raise RuntimeError("no Windows OCR language is installed")
    return engine, OcrEngine.max_image_dimension


# (upscale factor, resampling filter). The filter changes what the engine trips over as much as the
# scale does, so mixing the two filters gives more independent readings at no extra cost.
OCR_PASSES = ((1.5, Image.LANCZOS), (2.0, Image.BILINEAR), (3.0, Image.LANCZOS), (3.5, Image.BILINEAR))
SMALL, MARGIN = 100, 12  # pixels: crops with a side under SMALL get MARGIN pixels of background around them


def ocr_passes(size, max_dim):
    """The passes to run, with factors capped so the image stays within the engine's size limit.

    Small UI text reads far better enlarged, and each pass makes different mistakes (a line read
    at 3x can be skipped entirely at 2x), so every pass runs and detections are combined.
    """
    cap = max_dim / max(size)
    return sorted({(min(scale, cap), resample) for scale, resample in OCR_PASSES})


async def _recognize(engine, img, scale, resample=Image.LANCZOS):
    from winrt.windows.graphics.imaging import BitmapPixelFormat, SoftwareBitmap
    from winrt.windows.storage.streams import DataWriter
    margin = MARGIN if min(img.size) < SMALL else 0
    if margin:
        # The engine reads little or nothing in an image a line or two high (a crop drawn tightly
        # around one key). Larger crops gain nothing from a margin.
        rgb = img.convert("RGB")
        background = max(rgb.getcolors(rgb.width * rgb.height))[1]
        img = ImageOps.expand(rgb, margin, background)
    big = img.resize((max(1, round(img.width * scale)), max(1, round(img.height * scale))), resample)
    writer = DataWriter()
    writer.write_bytes(big.convert("RGBA").tobytes("raw", "BGRA"))
    bitmap = SoftwareBitmap.create_copy_from_buffer(
        writer.detach_buffer(), BitmapPixelFormat.BGRA8, big.width, big.height)
    result = await engine.recognize_async(bitmap)
    sx, sy = img.width / big.width, img.height / big.height
    return [[(w.text.translate(_SLASHED_ZERO), (w.bounding_rect.x * sx - margin, w.bounding_rect.y * sy - margin,
                       w.bounding_rect.width * sx, w.bounding_rect.height * sy))
             for w in line.words]
            for line in result.lines]


def ocr_lines(img, scale=2.0):
    """OCR one image at one scale; returns lines of (text, (x, y, w, h)) in image pixels."""
    engine, _ = _ocr_engine()
    return asyncio.run(_recognize(engine, img, scale))


def skipped_text(grey, runs):
    """Boxes around rows of text-like ink that no OCR run read anything in.

    The engine drops words it does not believe in, and a long random token is exactly that: a ghp_ token was
    skipped in every pass more often than it was read. Rows of ink are found from horizontal contrast,
    which letters have in every pixel row and ruled lines do not.
    """
    ink = ImageChops.difference(grey, ImageChops.offset(grey, 1, 0)).point(lambda v: 255 if v > 24 else 0)
    ink.paste(0, (0, 0, 1, grey.height))  # offset() wraps around
    draw = ImageDraw.Draw(ink)
    for lines in runs:
        for words in lines:
            for _, (x, y, w, h) in words:
                draw.rectangle((x - 2, y - 2, x + w + 2, y + h + 2), fill=0)
    cell = 4  # pixels; rows are searched as bytes, one per cell, which keeps a full screen under 0.1 s
    small = ink.crop((0, 0, grey.width + cell - 1, grey.height)).reduce((cell, 1))
    data, width = small.tobytes(), small.width
    bands, above = [], []  # [x0, x1, first row, last row] in cells and pixel rows; above: those in the last row
    for y in range(small.height):
        row, current = data[y * width:(y + 1) * width], []
        for match in re.finditer(rb"[^\0](?:\0{0,2}[^\0]){19,}", row):  # 80 pixels of ink with gaps under 12
            x0, x1 = match.span()
            band = next((band for band in above if band[0] < x1 and band[1] > x0), None)
            if band:
                band[:] = min(band[0], x0), max(band[1], x1), band[2], y
            else:
                band = [x0, x1, y, y]
                bands.append(band)
            current.append(band)
        above = current
    boxes = []
    for x0, x1, y0, y1 in bands:
        height = y1 - y0 + 1  # about the height of a lowercase x, so tall letters need more on both sides
        if 4 <= height <= 24:
            boxes.append((max(0, x0 * cell - 4), max(0, y0 - height // 2 - 2),
                          min(grey.width, x1 * cell + 4), min(grey.height, y1 + height // 2 + 3)))
    return boxes


def cut_pieces(grey, box):
    """Split a row of text into pieces of a dozen letters or so, cutting in the emptiest column nearby."""
    x0, y0, x1, y1 = box
    height, pieces = y1 - y0, []
    while x1 - x0 > 8 * height:
        def ink(x):
            low, high = grey.crop((x, y0, x + 1, y1)).getextrema()
            return high - low
        cut = min(range(x0 + 5 * height, x0 + 7 * height), key=ink)
        pieces.append((x0, y0, cut, y1))
        x0 = cut
    return pieces + [(x0, y0, x1, y1)]


async def _reread(img, grey, boxes):
    """OCR rows of text again in short pieces, which the engine is much more willing to read.
    All pieces go into one image, one per line, so this costs a single extra pass."""
    pieces = [(i, piece) for i, box in enumerate(boxes) for piece in cut_pieces(grey, box)]
    pieces = pieces[:300]  # far more than any page of text needed; a photo can look like thousands of rows
    rgb, gap = img.convert("RGB"), 16
    sheet = Image.new("RGB", (max(p[2] - p[0] for _, p in pieces) + 2 * gap,
                              sum(p[3] - p[1] + gap for _, p in pieces) + gap), match_color(rgb, boxes[0]))
    places, y = [], gap
    for i, piece in pieces:
        sheet.paste(rgb.crop(piece), (gap, y))
        places.append((i, piece, y))
        y += piece[3] - piece[1] + gap
    engine, max_dim = _ocr_engine()
    rows = {}
    for words in await _recognize(engine, sheet, min(2.0, max_dim / max(sheet.size))):
        for text, (x, y, w, h) in words:
            i, piece, top = min(places, key=lambda p: abs(p[2] + (p[1][3] - p[1][1]) / 2 - y - h / 2))
            rows.setdefault(i, []).append((text, (x - gap + piece[0], y - top + piece[1], w, h)))
    return [sorted(words, key=lambda word: word[1][0]) for words in rows.values()]


def _code_rect(position, grey):
    """(bounding box, plausible) of a located code. Without decoded data to confirm it, a location is only
    believed if it is an upright square of at least 30 pixels with a mix of dark and light nearly everywhere.
    Table text gives other shapes, and three checkboxes in a square have nothing between them."""
    corners = [(c.x, c.y) for c in (position.top_left, position.top_right,
                                    position.bottom_right, position.bottom_left)]
    xs, ys = zip(*corners)
    x, y, w, h = min(xs), min(ys), max(xs) - min(xs), max(ys) - min(ys)
    sides = [math.dist(a, b) for a, b in zip(corners, corners[1:] + corners[:1])]
    if min(sides) < 30 or max(sides) > 1.15 * min(sides) or max(w, h) > 1.2 * max(sides):
        return (x, y, w, h), False
    crop = grey.crop((x, y, x + w, y + h))
    low, high = crop.getextrema()
    thirds = crop.point(lambda v: 255 if v > (low + high) / 2 else 0).resize((3, 3), Image.BOX).getdata()
    return (x, y, w, h), sum(50 < share < 205 for share in thirds) >= 7  # damage may fill a part or two


def read_qr_codes(img):
    """Every QR code in the image as (cleaned payload, (x, y, w, h)); the payload is UNREADABLE for a code
    that was located but not decoded."""
    import zxingcpp
    codes, unread, grey = [], [], img.convert("L")
    for code in zxingcpp.read_barcodes(img.convert("RGB"), formats=zxingcpp.BarcodeFormat.QRCode,
                                       text_mode=zxingcpp.TextMode.Plain, return_errors=True):
        rect, plausible = _code_rect(code.position, grey)
        if code.valid:
            codes.append((clean_payload(code.text), rect))
        elif plausible:
            unread.append((UNREADABLE, rect))
    for code in sorted(unread, key=lambda code: -code[1][2]):  # one failed code is reported several times
        x, y, w, h = code[1]
        if all(_overlap((x, y, x + w, y + h), (x2, y2, x2 + w2, y2 + h2)) < 0.5 for _, (x2, y2, w2, h2) in codes):
            codes.append(code)
    return codes


def cover_word(grey, rect):
    """Widen a detected box to the right end of the printed word it sits on.

    The engine sometimes reads only the start of a value: "arn:aws:iam." with the account ID after it
    left out in every pass. The pixels still show the word going on, so follow them to the next gap.
    Only to the right: in small fonts a box growing left can jump the space and cover the label.
    """
    x0, y0, x1, y1 = rect
    top, bottom = max(0, y0 + PAD - 1), min(grey.height, y1 - PAD + 2)  # one row past the letters, so a
    height = min(max(1, bottom - top - 2), 60)  # tall stroke does not look like a blank column
    start = last = x1 - PAD
    for x in range(start + 1, min(grey.width, start + 30 * height)):
        low, high = grey.crop((x, top, x + 1, bottom)).getextrema()
        if high - low > 24:  # a column with ink in it
            last = x
        elif x - last > 0.3 * height:  # wider than a gap between letters
            break
    else:
        if start + 30 * height < grey.width:
            return rect  # no gap anywhere: a busy background or a ruled line, not a word
    return x0, y0, min(grey.width - 1, max(x1, last + PAD)), y1


async def _recognize_all(img):
    engine, max_dim = _ocr_engine()
    passes = ocr_passes(img.size, max_dim)
    # At the same time, which is about a third faster. An engine refuses to run two images at once,
    # so each pass gets its own.
    engines = [engine] + [_ocr_engine()[0] for _ in passes[1:]]
    return await asyncio.gather(*(_recognize(e, img, *p) for e, p in zip(engines, passes)))


def add_skipped(img, grey, runs):
    """The runs, with text the engine skipped in all of them read again and added."""
    skipped = skipped_text(grey, runs)
    more = asyncio.run(_reread(img, grey, skipped)) if skipped else []
    return [fill_gaps(run, [more], img.size) for run in runs] if more else runs


OCR_FAILED = "OCR FAILED: no text was auto-redacted. Draw boxes over anything sensitive."
QR_FAILED = "QR codes were not checked: the decoder failed. Cover any code yourself."
QR_UNREADABLE = "A QR code could not be read, so it is covered. Turn its box off only if you know what it holds."


def scan(img, terms=()):
    """OCR in every pass, read QR codes, and detect; returns (merged boxes, seconds, lines, warnings).

    lines, for the Text view, is the OCR run that read the most characters, with its gaps filled from
    the others, plus one line per QR code. warnings are the messages for the banner, worst first. OCR and
    QR decoding fail separately, so one of them still protects what it can when the other breaks.
    """
    start, warnings, runs, grey = time.perf_counter(), [], [[]], img.convert("L")
    try:
        runs = [join_rows(lines) for lines in asyncio.run(_recognize_all(img))]
        runs = [fill_gaps(run, runs[:i] + runs[i + 1:], img.size) for i, run in enumerate(runs)]
        runs = add_skipped(img, grey, runs)
    except Exception:
        log.exception("OCR failed")
        warnings.append(OCR_FAILED)
    boxes = [(cover_word(grey, rect), reason) for lines in runs for rect, reason in detect(lines, img.size, terms)]
    best = max(runs, key=lambda lines: sum(len(text) for words in lines for text, _ in words))
    try:
        codes = read_qr_codes(img)
    except Exception as exc:  # only the error type is logged, never the content
        log.error("QR decoding failed: %s", type(exc).__name__)
        codes = []
        warnings.append(QR_FAILED)
    if any(text == UNREADABLE for text, _ in codes):
        warnings.append(QR_UNREADABLE)
    boxes += detect_qr(codes, img.size, terms)
    return merge_boxes(boxes), time.perf_counter() - start, add_qr_lines(best, codes), warnings


# --------------------------------------------------------------------------- export

def match_color(img, rect, ring=3):
    """Median colour of a thin ring just outside a box, so a fill blends into the page.
    Only pixels outside the box are read, so the colour says nothing about what was under it."""
    x0, y0, x1, y1 = rect
    w, h = img.size
    strips = [(x0, max(0, y0 - ring), x1 + 1, y0), (x0, y1 + 1, x1 + 1, min(h, y1 + 1 + ring)),
              (max(0, x0 - ring), y0, x0, y1 + 1), (x1 + 1, y0, min(w, x1 + 1 + ring), y1 + 1)]
    pixels = [p for s in strips if s[2] > s[0] and s[3] > s[1] for p in img.crop(s).getdata()]
    if not pixels:
        return (0, 0, 0)
    return tuple(sorted(p[i] for p in pixels)[len(pixels) // 2] for i in range(3))


def render(img, rects, fill="black"):
    """Burn solid boxes into a copy. fill is a colour, or "match" for each box's surrounding
    background so the redaction blends in. Always one flat colour, never blur or pixelation:
    mosaicked text can be recovered (the Depix tool does exactly that), a solid fill cannot."""
    out = img.convert("RGB")  # always a new image; the crop itself is never modified
    # Sample every colour before drawing, so one fill never bleeds into a neighbour's sample.
    colors = [match_color(out, rect) if fill == "match" else fill for rect in rects]
    draw = ImageDraw.Draw(out)
    for rect, color in zip(rects, colors):
        draw.rectangle(rect, fill=color)
    out.info.clear()
    return out


def write_png(img, path):
    """Plain PNG: no text, EXIF or ICC chunks, so the file carries no metadata."""
    clean = img.convert("RGB")
    clean.info.clear()
    clean.save(path, "PNG")


def default_name():
    return f"redactshot_{datetime.now():%Y%m%d_%H%M%S}.png"


def save_png(img, folder):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    base = path = folder / default_name()
    n = 2
    while path.exists():  # two saves in the same second must not overwrite each other
        path = base.with_stem(f"{base.stem}-{n}")
        n += 1
    write_png(img, path)
    return path


def copy_to_clipboard(img):
    """Put the image on the clipboard as CF_DIB and opt it out of clipboard history and cloud
    sync, so a missed redaction does not linger in Win+V or reach other devices."""
    buffer = io.BytesIO()
    img.convert("RGB").save(buffer, "BMP")
    _set_clipboard(win32clipboard.CF_DIB, buffer.getvalue()[14:])  # CF_DIB = BMP minus its 14-byte header


def copy_text_to_clipboard(text):
    """Same as copy_to_clipboard, for text: kept out of clipboard history and cloud sync."""
    _set_clipboard(win32clipboard.CF_UNICODETEXT, text)


def _set_clipboard(fmt, data):
    for _ in range(20):
        try:
            win32clipboard.OpenClipboard()
            break
        except pywintypes.error:
            time.sleep(0.05)  # another program is holding the clipboard open
    else:
        raise RuntimeError("the clipboard is busy")
    try:
        win32clipboard.EmptyClipboard()
        win32clipboard.SetClipboardData(fmt, data)
        off = struct.pack("<I", 0)
        for name in ("CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
            win32clipboard.SetClipboardData(win32clipboard.RegisterClipboardFormat(name), off)
    finally:
        win32clipboard.CloseClipboard()


# --------------------------------------------------------------------------- settings and terms

TERMS_TEMPLATE = """\
# RedactShot user terms. Anything listed here is blacked out wherever it appears.
# One term per line; lines starting with # are ignored. Matching ignores case,
# spaces and punctuation, and tolerates small OCR mistakes.
#
# Good things to list:
#   your 12-digit AWS account ID
#   your root user email address
#   your AWS account name or alias
#
# Never put secret access keys or passwords here: this is a plain text file.
# It lives in %APPDATA%\\RedactShot, outside the code folder, so it cannot be committed.
"""


def load_terms(path=TERMS_FILE):
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(TERMS_TEMPLATE, encoding="utf-8")
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def load_settings():
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save_settings(settings):
    APP_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(settings, indent=2), encoding="utf-8")


# --------------------------------------------------------------------------- Win32 plumbing
# Own WinDLL instances so these argtypes do not leak into other users of ctypes.windll.

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
dwmapi = ctypes.WinDLL("dwmapi")

LRESULT = ctypes.c_ssize_t  # pointer-sized; the default c_int return overflows on 64-bit
HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD), ("flags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


class MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT), ("rcWork", wintypes.RECT),
                ("dwFlags", wintypes.DWORD)]


user32.SetWindowsHookExW.argtypes = (ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD)
user32.SetWindowsHookExW.restype = wintypes.HHOOK
user32.CallNextHookEx.argtypes = (wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
user32.CallNextHookEx.restype = LRESULT
user32.UnhookWindowsHookEx.argtypes = (wintypes.HHOOK,)
user32.RegisterHotKey.argtypes = (wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT)
user32.GetMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT)
user32.PostThreadMessageW.argtypes = (wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
user32.GetAsyncKeyState.argtypes = (ctypes.c_int,)
user32.GetAsyncKeyState.restype = ctypes.c_short
user32.keybd_event.argtypes = (wintypes.BYTE, wintypes.BYTE, wintypes.DWORD, ctypes.c_size_t)
user32.GetSystemMetrics.argtypes = (ctypes.c_int,)
user32.MessageBoxW.argtypes = (wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT)
user32.GetAncestor.argtypes = (wintypes.HWND, wintypes.UINT)
user32.GetAncestor.restype = wintypes.HWND
user32.GetForegroundWindow.restype = wintypes.HWND
user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
user32.AttachThreadInput.argtypes = (wintypes.DWORD, wintypes.DWORD, wintypes.BOOL)
user32.SetForegroundWindow.argtypes = (wintypes.HWND,)
user32.EnumWindows.argtypes = (WNDENUMPROC, wintypes.LPARAM)
user32.IsWindowVisible.argtypes = (wintypes.HWND,)
user32.IsIconic.argtypes = (wintypes.HWND,)
user32.GetWindowLongW.argtypes = (wintypes.HWND, ctypes.c_int)
user32.GetClassNameW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
user32.MonitorFromRect.argtypes = (ctypes.POINTER(wintypes.RECT), wintypes.DWORD)
user32.MonitorFromRect.restype = wintypes.HMONITOR
user32.GetMonitorInfoW.argtypes = (wintypes.HMONITOR, ctypes.POINTER(MONITORINFO))
dwmapi.DwmGetWindowAttribute.argtypes = (wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)
dwmapi.DwmGetWindowAttribute.restype = ctypes.c_long  # HRESULT, 0 is success
kernel32.GetModuleHandleW.argtypes = (wintypes.LPCWSTR,)
kernel32.GetModuleHandleW.restype = wintypes.HMODULE

WM_HOTKEY, WM_KEYDOWN, WM_SYSKEYDOWN = 0x0312, 0x0100, 0x0104
WM_REHOOK = 0x8000 + 1  # WM_APP + 1: our own "reinstall the hook" thread message
WH_KEYBOARD_LL, HC_ACTION = 13, 0
MOD_CONTROL, MOD_SHIFT, MOD_NOREPEAT = 0x2, 0x4, 0x4000
VK_SHIFT, VK_LWIN, VK_RWIN, VK_SNAPSHOT = 0x10, 0x5B, 0x5C, 0x2C
VK_MASK = 0xE8  # unassigned virtual key, tapped so a lone Win release does not open Start
KEYEVENTF_KEYUP = 0x2
SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN = 76, 77
MB_ICONWARNING, MB_TOPMOST = 0x30, 0x40000
GA_ROOT = 2
HOTKEY_ID = 1
GWL_EXSTYLE, WS_EX_TRANSPARENT, WS_EX_TOOLWINDOW = -20, 0x20, 0x80
DWMWA_EXTENDED_FRAME_BOUNDS, DWMWA_CLOAKED = 9, 14
MONITOR_DEFAULTTONULL, MONITOR_DEFAULTTONEAREST = 0, 2


def _pressed(vk):
    return bool(user32.GetAsyncKeyState(vk) & 0x8000)


def list_windows():
    """Bounds (x0, y0, x1, y1) of the windows a person would call windows, topmost first."""
    found = []

    def visit(hwnd, _):
        if not user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
            return True
        # Tool windows are the taskbar, tooltips and floating palettes; transparent ones are overlays that let
        # clicks through and often cover the whole screen without showing anything.
        if user32.GetWindowLongW(hwnd, GWL_EXSTYLE) & (WS_EX_TOOLWINDOW | WS_EX_TRANSPARENT):
            return True
        name = ctypes.create_unicode_buffer(64)
        user32.GetClassNameW(hwnd, name, len(name))
        # Cloaked windows are on another virtual desktop, or are suspended Store apps: "visible" but not shown.
        cloaked, rect = wintypes.DWORD(), wintypes.RECT()
        dwmapi.DwmGetWindowAttribute(hwnd, DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked))
        # Not GetWindowRect, which includes the invisible resize border around every window.
        failed = dwmapi.DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, ctypes.byref(rect),
                                              ctypes.sizeof(rect))
        if not failed and not cloaked.value and name.value not in ("Progman", "WorkerW"):  # the desktop itself
            found.append((rect.left, rect.top, rect.right, rect.bottom))
        return True

    callback = WNDENUMPROC(visit)  # referenced until EnumWindows returns, which is when the last call is over
    user32.EnumWindows(callback, 0)
    return found


def monitor_rect(box, flag=MONITOR_DEFAULTTONEAREST):
    """Bounds of the monitor that a screen box is on, or None (only with MONITOR_DEFAULTTONULL)."""
    monitor = user32.MonitorFromRect(ctypes.byref(wintypes.RECT(*box)), flag)
    info = MONITORINFO(cbSize=ctypes.sizeof(MONITORINFO))
    if not monitor or not user32.GetMonitorInfoW(monitor, ctypes.byref(info)):
        return None
    r = info.rcMonitor
    return r.left, r.top, r.right, r.bottom


def bring_to_front(win):
    """Give a new window keyboard focus while another app is in the foreground. Windows only
    lets the foreground thread hand over focus, so briefly share its input queue."""
    win.update_idletasks()
    hwnd = user32.GetAncestor(win.winfo_id(), GA_ROOT)
    other = user32.GetWindowThreadProcessId(user32.GetForegroundWindow(), None)
    mine = kernel32.GetCurrentThreadId()
    attached = other not in (0, mine) and user32.AttachThreadInput(other, mine, True)
    try:
        win.lift()
        user32.SetForegroundWindow(hwnd)
        win.focus_force()
    finally:
        if attached:
            user32.AttachThreadInput(other, mine, False)


class KeyListener(threading.Thread):
    """Owns the global shortcuts.

    Hotkey messages and low-level hook callbacks are delivered to the thread that registered
    them, so this thread runs its own Win32 message loop. It never touches Tk; it only puts
    ("trigger",) or, for Shift+PrintScreen, ("repeat",) on a queue that the Tk thread polls.
    """

    def __init__(self, events, take_os_keys):
        super().__init__(name="keys", daemon=True)
        self.events = events
        self.take_os_keys = take_os_keys
        self.ready = threading.Event()
        self.ok = False
        self.thread_id = None
        self._hook = None
        self._held = set()  # trigger keys whose key-down was swallowed, so their key-up is too
        self._proc = HOOKPROC(self._on_key)  # keep a reference: a collected callback crashes

    def run(self):
        self.thread_id = kernel32.GetCurrentThreadId()
        # RegisterHotKey fails if the combination is taken, which is also the single-instance check.
        # A global hotkey is seen before any app's own shortcuts, so it beats Edge's web capture.
        modifiers = MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT
        self.ok = bool(user32.RegisterHotKey(None, HOTKEY_ID, modifiers, ord("S")))
        if self.ok and self.take_os_keys:
            self._install_hook()
        self.ready.set()
        msg = wintypes.MSG()
        while self.ok and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == WM_HOTKEY:
                self.events.put(("trigger",))
            elif msg.message == WM_REHOOK:
                self._install_hook()

    def rehook(self):
        """Reinstall the hook from the key thread. Windows silently removes a low-level hook that
        once responds too slowly, so this runs after every capture as cheap insurance."""
        if self.take_os_keys and self.thread_id:
            user32.PostThreadMessageW(self.thread_id, WM_REHOOK, 0, 0)

    def _install_hook(self):
        if self._hook:
            user32.UnhookWindowsHookEx(self._hook)
        self._hook = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._proc, kernel32.GetModuleHandleW(None), 0)
        if not self._hook:
            log.error("keyboard hook not installed", exc_info=ctypes.WinError(ctypes.get_last_error()))

    def _on_key(self, code, wparam, lparam):
        # Runs inside every keystroke on the system, so it only decides and enqueues.
        try:
            if code == HC_ACTION and self._swallow(KBDLLHOOKSTRUCT.from_address(lparam).vkCode,
                                                   wparam in (WM_KEYDOWN, WM_SYSKEYDOWN)):
                return 1  # swallowed: Snipping Tool never sees the key
        except Exception:
            log.exception("keyboard hook error")
        return user32.CallNextHookEx(None, code, wparam, lparam)

    def _swallow(self, vk, down):
        if not down:
            if vk in self._held:
                self._held.discard(vk)
                return True
            return False
        win = _pressed(VK_LWIN) or _pressed(VK_RWIN)
        if vk == VK_SNAPSHOT or (vk == ord("S") and win and _pressed(VK_SHIFT)):
            if vk not in self._held:  # the first key-down, not auto-repeat
                self._held.add(vk)
                repeat = vk == VK_SNAPSHOT and _pressed(VK_SHIFT)
                self.events.put(("repeat",) if repeat else ("trigger",))
            if win:
                # With the combo swallowed, Windows would see a lone Win tap on release and open
                # Start. A dummy key in between stops that (the AutoHotkey "mask key" trick).
                user32.keybd_event(VK_MASK, 0, 0, 0)
                user32.keybd_event(VK_MASK, 0, KEYEVENTF_KEYUP, 0)
            return True
        return False


# --------------------------------------------------------------------------- windows

# Boxes here are (x0, y0, x1, y1) with x1 and y1 exclusive. Screen boxes count from the primary monitor's corner,
# so they can be negative; shot boxes count from the corner of the frozen grab.

def shift_box(box, dx, dy):
    return box[0] + dx, box[1] + dy, box[2] + dx, box[3] + dy


def clamp_box(box, size):
    """The part of a shot box that is inside the shot, or None if under 5 pixels of it are."""
    x0, y0, x1, y1 = max(0, box[0]), max(0, box[1]), min(size[0], box[2]), min(size[1], box[3])
    return (x0, y0, x1, y1) if x1 - x0 >= 5 and y1 - y0 >= 5 else None


def box_at(boxes, x, y):
    """The first box that contains a point, which is the topmost window if they are in that order."""
    return next((b for b in boxes if b[0] <= x < b[2] and b[1] <= y < b[3]), None)


class CaptureOverlay:
    """Full-screen, dimmed, frozen copy of the desktop. Drag a region or click a window; F takes the
    monitor under the cursor, R the last region again. Esc, right-click or a click on no window cancels.

    windows (topmost first) and last are shot boxes. on_done gets the crop and its shot box, or None twice.
    """

    def __init__(self, root, shot, origin, windows, last, on_done):
        self.shot, self.origin, self.windows, self.last, self.on_done = shot, origin, windows, last, on_done
        self.start = None
        self.win = tk.Toplevel(root)
        self.win.title("RedactShot Capture")
        self.win.overrideredirect(True)
        self.win.attributes("-topmost", True)
        self.win.geometry(f"{shot.width}x{shot.height}+{origin[0]}+{origin[1]}")  # "+-1920" is valid Tk
        self.photo = ImageTk.PhotoImage(ImageEnhance.Brightness(shot).enhance(0.6))
        self.canvas = tk.Canvas(self.win, width=shot.width, height=shot.height,
                                highlightthickness=0, cursor="crosshair")
        self.canvas.pack()
        self.canvas.create_image(0, 0, anchor="nw", image=self.photo)
        self.rect = self.canvas.create_rectangle(0, 0, 0, 0, outline="#00a8ff", width=2, state="hidden")
        x, y = self.win.winfo_pointerx() - origin[0], self.win.winfo_pointery() - origin[1]
        self._draw_hint(self._monitor(x, y))
        self._outline(box_at(self.windows, x, y))
        self.canvas.bind("<Motion>", lambda e: self._outline(box_at(self.windows, e.x, e.y)))
        self.canvas.bind("<ButtonPress-1>", self.press)
        self.canvas.bind("<B1-Motion>", self.drag)
        self.canvas.bind("<ButtonRelease-1>", self.release)
        self.canvas.bind("<ButtonPress-3>", lambda _e: self.finish(None))
        self.win.bind("<KeyPress>", self.key)
        bring_to_front(self.win)

    def _monitor(self, x, y):
        """Shot box of the monitor at a point of the shot."""
        x, y = x + self.origin[0], y + self.origin[1]
        rect = monitor_rect((x, y, x + 1, y + 1))
        return rect and clamp_box(shift_box(rect, -self.origin[0], -self.origin[1]), self.shot.size)

    def _draw_hint(self, monitor):
        """The keys, at the top of the monitor in use. Drawn on the overlay only: crops come from the shot."""
        x0, y0, x1, _ = monitor or (0, 0, *self.shot.size)
        keys = "Drag: region    Click: window    F: full screen" + ("    R: last region" if self.last else "")
        text = self.canvas.create_text((x0 + x1) // 2, y0 + 24, text=keys + "    Esc: cancel", fill=FG, font=FONT)
        left, top, right, bottom = self.canvas.bbox(text)
        plate = self.canvas.create_rectangle(left - 12, top - 5, right + 12, bottom + 5, fill=BG, outline="")
        self.canvas.tag_lower(plate, text)

    def _outline(self, box):
        if box:
            self.canvas.coords(self.rect, *box)
        self.canvas.itemconfigure(self.rect, state="normal" if box else "hidden")

    def _drag_box(self, event):
        (x0, y0), x1, y1 = self.start, event.x, event.y
        return min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1)

    def _is_click(self, event):
        return max(abs(event.x - self.start[0]), abs(event.y - self.start[1])) < 5

    def key(self, event):
        key = event.keysym.lower()
        if key == "escape":
            self.finish(None)
        elif key == "f":
            self.finish(self._monitor(event.x, event.y))
        elif key == "r" and self.last:
            self.finish(self.last)

    def press(self, event):
        self.start = event.x, event.y

    def drag(self, event):
        if self.start and not self._is_click(event):  # until then the window under the cursor stays outlined
            self._outline(self._drag_box(event))

    def release(self, event):
        if self.start:
            click = self._is_click(event)
            self.finish(box_at(self.windows, *self.start) if click else clamp_box(self._drag_box(event), self.shot.size))

    def finish(self, box):
        self.win.destroy()
        shot, self.shot, self.photo = self.shot, None, None  # the full-screen grab is no longer referenced
        self.on_done(shot.crop(box) if box else None, box)


@dataclass
class Box:
    rect: tuple  # (x0, y0, x1, y1), inclusive, in crop pixels
    reason: str
    on: bool = True


BG, FG, DIM, HOVER = "#1c1c1e", "#e5e5e7", "#8e8e93", "#2c2c2e"
ACCENT, ACCENT_HOVER, DANGER = "#0a84ff", "#409cff", "#ff453a"
FONT = ("Segoe UI", 10)
FILL_CHOICES = (("black", "Black"), ("match", "Match background"))


def _hex(color):
    """'black', '#123456' or (r, g, b) as a Tk '#rrggbb' string."""
    rgb = ImageColor.getrgb(color) if isinstance(color, str) else color
    return "#%02x%02x%02x" % tuple(rgb[:3])


def dark_title_bar(win):
    """Ask Windows for a dark title bar so the window frame matches the dark content."""
    try:
        win.update_idletasks()
        hwnd = user32.GetAncestor(win.winfo_id(), GA_ROOT)
        on = ctypes.c_int(1)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 20, ctypes.byref(on), ctypes.sizeof(on))
    except (AttributeError, OSError):
        pass


class FlatButton(tk.Label):
    """A plain text button. Tk's native buttons cannot be restyled on Windows."""

    def __init__(self, parent, text, command, primary=False):
        self.normal = (ACCENT, "white") if primary else (BG, FG)
        self.hover_bg = ACCENT_HOVER if primary else HOVER
        super().__init__(parent, text=text, font=FONT, padx=12, pady=5, cursor="hand2",
                         bg=self.normal[0], fg=self.normal[1])
        self.command, self.enabled = command, True
        self.bind("<Enter>", lambda _e: self.enabled and self.configure(bg=self.hover_bg))
        self.bind("<Leave>", lambda _e: self.configure(bg=self.normal[0]))
        self.bind("<ButtonRelease-1>", lambda _e: self.enabled and self.command())

    def set_enabled(self, enabled):
        self.enabled = enabled
        self.configure(fg=self.normal[1] if enabled else DIM, cursor="hand2" if enabled else "arrow")


class ReviewWindow:
    """Shows the crop with its redactions exactly as they will be exported. Export stays
    disabled until the scan has finished, so nothing unredacted can leave early."""

    HINT = "Click a box to toggle it, drag to add one"

    def __init__(self, root, crop, settings, on_close):
        self.crop, self.settings, self.on_close = crop, settings, on_close
        self.boxes, self.ready, self.start, self.dragging, self.picking = [], False, None, False, False
        self.lines, self.text_win = [], None
        self.fill = settings.get("fill", "black")
        self.hint, self.count_text = "Scanning...", ""
        self.win = tk.Toplevel(root, bg=BG)
        self.win.title("RedactShot")
        self.win.attributes("-topmost", True)
        self.win.protocol("WM_DELETE_WINDOW", self.close)
        dark_title_bar(self.win)

        screen_w, screen_h = self.win.winfo_screenwidth(), self.win.winfo_screenheight()
        self.scale = min(1.0, 0.85 * screen_w / crop.width, (0.85 * screen_h - 100) / crop.height)
        preview = crop
        if self.scale < 1:
            preview = crop.resize((max(1, round(crop.width * self.scale)),
                                   max(1, round(crop.height * self.scale))), Image.LANCZOS)
        self.photo = ImageTk.PhotoImage(preview)

        self.banner = tk.Label(self.win, bg=DANGER, fg="white", font=FONT, padx=12, pady=6)
        self.canvas = tk.Canvas(self.win, width=preview.width, height=preview.height, bg=BG,
                                highlightthickness=0, cursor="tcross")
        self.canvas.pack(padx=12, pady=(12, 0))
        self.canvas.create_image(0, 0, anchor="nw", image=self.photo)

        bar = tk.Frame(self.win, bg=BG)
        bar.pack(fill="x", padx=12, pady=10)
        self.status = tk.Label(bar, text=self.hint, bg=BG, fg=DIM, font=FONT, anchor="w")
        self.status.pack(side="left", fill="x", expand=True)
        self.copy_button = FlatButton(bar, "Copy", self.copy, primary=True)
        self.save_button = FlatButton(bar, "Save", self.save)
        self.save_as_button = FlatButton(bar, "Save as...", self.save_as)
        self.text_button = FlatButton(bar, "Text", self.show_text)
        self.clear_button = FlatButton(bar, "Clear all", self.toggle_all)
        self.fill_button = FlatButton(bar, "Fill", self.fill_menu)
        for button in (self.copy_button, self.save_button, self.save_as_button, self.text_button,
                       self.clear_button, self.fill_button):
            button.pack(side="right", padx=(6, 0))
        self.fill_button.configure(padx=12)
        self.swatch = tk.Frame(bar, width=12, height=12, highlightthickness=1, highlightbackground=DIM,
                               cursor="hand2")
        self.swatch.pack(side="right", before=self.fill_button, padx=(6, 0))
        self.swatch.bind("<ButtonRelease-1>", lambda _e: self.fill_menu())
        self.export_buttons = (self.copy_button, self.save_button, self.save_as_button, self.text_button,
                               self.clear_button)
        for button in self.export_buttons:
            button.set_enabled(False)

        for sequence, action in (("<Return>", self.copy), ("<Control-c>", self.copy),
                                 ("<Control-C>", self.copy), ("<Control-s>", self.save),
                                 ("<Control-S>", self.save), ("<Escape>", self.escape)):
            self.win.bind(sequence, lambda _e, action=action: action())
        self.canvas.bind("<ButtonPress-1>", self.press)
        self.canvas.bind("<B1-Motion>", self.drag)
        self.canvas.bind("<ButtonRelease-1>", self.release)
        self.canvas.bind("<Motion>", self.hover)

        self.redraw()
        self.win.update_idletasks()
        x = (screen_w - self.win.winfo_reqwidth()) // 2
        y = (screen_h - self.win.winfo_reqheight()) // 2
        self.win.geometry(f"+{max(0, x)}+{max(0, y)}")
        bring_to_front(self.win)

    def scan_done(self, found, seconds, lines, warnings):
        if warnings:
            self.banner.configure(text="\n".join(warnings))
            self.banner.pack(before=self.canvas, fill="x")
        self.boxes += [Box(rect, reason) for rect, reason in found]
        self.lines = lines
        self.ready = True
        for button in self.export_buttons:
            button.set_enabled(True)
        self.hint = self.HINT + (f"  -  scanned in {seconds:.1f} s" if seconds else "")
        self.redraw()

    # ---- drawing and editing
    def _box_color(self, box):
        return _hex(match_color(self.crop, box.rect)) if self.fill == "match" else _hex(self.fill)

    def redraw(self):
        self.canvas.delete("box")
        s = self.scale
        for box in self.boxes:
            x0, y0, x1, y1 = box.rect[0] * s, box.rect[1] * s, (box.rect[2] + 1) * s, (box.rect[3] + 1) * s
            if box.on:  # the fill is what gets exported; the thin outline is preview only
                self.canvas.create_rectangle(x0, y0, x1, y1, fill=self._box_color(box), outline=ACCENT,
                                             width=1, tags="box")
            else:
                self.canvas.create_rectangle(x0, y0, x1, y1, outline=DANGER, dash=(4, 3), width=1, tags="box")
        self.swatch.configure(bg="#808080" if self.fill == "match" else _hex(self.fill))
        on = sum(box.on for box in self.boxes)
        self.clear_button.configure(text="Restore all" if self.boxes and not on else "Clear all")
        off = len(self.boxes) - on
        self.count_text = f"{on} redacted" + (f", {off} off" if off else "")
        self.status.configure(text=self._status_text())
        if self.text_win:
            self._fill_text()

    def _status_text(self):
        if self.picking:
            return "Click the image to pick a fill colour. Esc cancels."
        return f"{self.count_text}  -  {self.hint}" if self.ready else self.hint

    def _to_crop(self, x, y):
        return (min(max(round(x / self.scale), 0), self.crop.width - 1),
                min(max(round(y / self.scale), 0), self.crop.height - 1))

    def _boxes_at(self, x, y):
        cx, cy = self._to_crop(x, y)
        return [b for b in self.boxes if b.rect[0] <= cx <= b.rect[2] and b.rect[1] <= cy <= b.rect[3]]

    def press(self, event):
        if self.picking:  # eyedropper: one click picks the fill colour
            self.picking = False
            self.canvas.configure(cursor="tcross")
            self.set_fill(_hex(self.crop.convert("RGB").getpixel(self._to_crop(event.x, event.y))))
            return
        self.start, self.dragging = (event.x, event.y), False

    def drag(self, event):
        if self.start and (self.dragging or abs(event.x - self.start[0]) + abs(event.y - self.start[1]) > 4):
            self.dragging = True
            self.canvas.delete("draft")
            self.canvas.create_rectangle(*self.start, event.x, event.y, outline=ACCENT, width=1, tags="draft")

    def release(self, event):
        if not self.start:
            return
        if self.dragging:
            self.canvas.delete("draft")
            (x0, y0), (x1, y1) = self._to_crop(*self.start), self._to_crop(event.x, event.y)
            self.boxes.append(Box((min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1)), "drawn by you"))
        else:
            hits = self._boxes_at(event.x, event.y)
            turn_on = not any(b.on for b in hits)  # overlapping boxes toggle together
            for box in hits:
                box.on = turn_on
        self.start = None
        self.redraw()
        self.hover(event)

    def hover(self, event):
        hits = self._boxes_at(event.x, event.y)
        text = "; ".join(("Redacted: " if b.on else "Visible: ") + b.reason for b in hits)
        self.status.configure(text=text or self._status_text())

    def toggle_all(self):
        """Clear every redaction, or bring them all back if none are on."""
        turn_on = not any(box.on for box in self.boxes)
        for box in self.boxes:
            box.on = turn_on
        self.redraw()

    # ---- text view
    def show_text(self):
        """Open the OCR text of the whole shot, with the same words hidden as in the image."""
        if not self.ready:
            return
        if self.text_win:
            bring_to_front(self.text_win)
            return
        self.text_win = tk.Toplevel(self.win, bg=BG)
        self.text_win.title("RedactShot - Text")
        self.text_win.transient(self.win)  # stays above the review window, which is also topmost
        self.text_win.attributes("-topmost", True)
        self.text_win.protocol("WM_DELETE_WINDOW", self.close_text)
        self.text_win.bind("<Escape>", lambda _e: self.close_text())
        dark_title_bar(self.text_win)
        self.text = tk.Text(self.text_win, width=80, height=24, wrap="word", bg=BG, fg=FG,
                            insertbackground=FG, selectbackground=ACCENT, relief="flat",
                            font=("Consolas", 10), padx=12, pady=12)
        self.text.pack(fill="both", expand=True)
        # Copies go through our clipboard writer, so they also stay out of Win+V history.
        self.text.bind("<<Copy>>", lambda _e: self.copy_text(selection=True) or "break")
        bar = tk.Frame(self.text_win, bg=BG)
        bar.pack(fill="x", padx=12, pady=10)
        self.text_status = tk.Label(bar, bg=BG, fg=DIM, font=FONT, anchor="w",
                                    text="Select text and press Ctrl+C, or copy it all")
        self.text_status.pack(side="left", fill="x", expand=True)
        FlatButton(bar, "Copy all", self.copy_text, primary=True).pack(side="right")
        self._fill_text()
        bring_to_front(self.text_win)

    def _fill_text(self):
        text = ocr_text(self.lines, [b.rect for b in self.boxes if b.on]) or "No text found."
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", text)
        self.text.configure(state="disabled")  # read-only, but still selectable

    def copy_text(self, selection=False):
        try:
            text = self.text.get("sel.first", "sel.last") if selection else self.text.get("1.0", "end-1c")
        except tk.TclError:
            return  # Ctrl+C with nothing selected
        try:
            copy_text_to_clipboard(text)
            self.text_status.configure(text="Copied")
        except Exception:
            log.exception("text copy failed")
            self.text_status.configure(text=f"Copy failed. Details: {ERROR_LOG}")

    def close_text(self):
        if self.text_win:
            self.text_win.destroy()
            self.text_win = None

    # ---- fill colour
    def fill_menu(self):
        menu = tk.Menu(self.win, tearoff=0, bg=HOVER, fg=FG, activebackground=ACCENT,
                       activeforeground="white", bd=0, font=FONT)
        for value, label in FILL_CHOICES:
            menu.add_command(label=("\u2713  " if self.fill == value else "     ") + label,
                             command=lambda value=value: self.set_fill(value))
        custom = self.fill not in dict(FILL_CHOICES)
        menu.add_command(label=("\u2713  " if custom else "     ") + "Pick from image",
                         command=self.start_picking)
        menu.add_command(label="     Custom colour...", command=self.custom_fill)
        menu.update_idletasks()
        menu.tk_popup(self.fill_button.winfo_rootx(),
                      self.fill_button.winfo_rooty() - menu.winfo_reqheight() - 4)

    def start_picking(self):
        self.picking = True
        self.canvas.configure(cursor="crosshair")
        self.status.configure(text=self._status_text())

    def custom_fill(self):
        _, color = colorchooser.askcolor(color=None if self.fill == "match" else _hex(self.fill),
                                         parent=self.win, title="Fill colour")
        if color:
            self.set_fill(color)

    def set_fill(self, fill):
        self.fill = fill
        self.settings["fill"] = fill
        try:
            save_settings(self.settings)
        except OSError:
            log.exception("could not save settings")
        self.redraw()

    # ---- export
    def _export(self, action):
        if not self.ready:
            return
        try:
            action(render(self.crop, [b.rect for b in self.boxes if b.on], self.fill))
        except Exception:
            log.exception("export failed")
            self.status.configure(text=f"Export failed. Details: {ERROR_LOG}")
            return
        self.close()

    def copy(self):
        self._export(copy_to_clipboard)

    def save(self):
        self._export(lambda img: save_png(img, self.settings.get("save_dir") or DEFAULT_SAVE_DIR))

    def save_as(self):
        if not self.ready:
            return
        folder = Path(self.settings.get("save_dir") or DEFAULT_SAVE_DIR)
        folder.mkdir(parents=True, exist_ok=True)
        path = filedialog.asksaveasfilename(parent=self.win, initialdir=str(folder),
                                            initialfile=default_name(), defaultextension=".png",
                                            filetypes=[("PNG image", "*.png")])
        if path:
            self.settings["save_dir"] = str(Path(path).parent)
            save_settings(self.settings)
            self._export(lambda img: write_png(img, path))

    def escape(self):
        if self.picking:  # Esc leaves the eyedropper first, then closes
            self.picking = False
            self.canvas.configure(cursor="tcross")
            self.redraw()
        else:
            self.close()

    def close(self):
        self.close_text()
        self.win.destroy()
        self.crop = self.photo = None  # drop the unredacted pixels and text
        self.boxes, self.lines = [], []
        self.on_close()


class App:
    """Tk-thread coordinator: turns queued events into a capture, a scan and a review."""

    def __init__(self, root, events, listener):
        self.root, self.events, self.listener = root, events, listener
        self.busy = False
        self.review = None
        self.session = 0
        self.origin = (0, 0)  # screen position of the current shot
        self.last = None  # screen box of the last capture; coordinates only, never pixels
        self.settings = load_settings()

    def poll(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] in ("trigger", "repeat"):
                    self.start_capture(repeat=event[0] == "repeat")
                elif event[0] == "scanned" and self.review and event[1] == self.session:
                    self.review.scan_done(*event[2:])
        except queue.Empty:
            pass
        except Exception:
            log.exception("event handling failed")
        finally:
            self.root.after(50, self.poll)

    def start_capture(self, repeat=False):
        if self.busy:
            return  # a capture or review is already open
        self.busy = True
        try:
            # Grab first, before any RedactShot window exists, so none of them ends up in the shot.
            shot = ImageGrab.grab(all_screens=True)
            self.origin = (user32.GetSystemMetrics(SM_XVIRTUALSCREEN), user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
            last = self.last_box(shot.size)
            if repeat and last:
                self.region_selected(shot.crop(last), last)
                return
            boxes = (clamp_box(self.to_shot(box), shot.size) for box in list_windows())
            CaptureOverlay(self.root, shot, self.origin, list(filter(None, boxes)), last, self.region_selected)
        except Exception:
            log.exception("capture failed")
            self.done()

    def to_shot(self, box):
        return shift_box(box, -self.origin[0], -self.origin[1])

    def last_box(self, size):
        """Shot box of the last capture, or None if it is no longer on any monitor (one was unplugged)."""
        if self.last and monitor_rect(self.last, MONITOR_DEFAULTTONULL):
            return clamp_box(self.to_shot(self.last), size)
        return None

    def region_selected(self, crop, box):
        if crop is None:
            self.done()
            return
        self.last = shift_box(box, *self.origin)
        self.session += 1
        self.review = ReviewWindow(self.root, crop, self.settings, self.done)
        try:
            terms = load_terms()  # re-read every time, so edits apply without a restart
        except OSError:
            log.exception("could not read terms file")
            terms = []
        threading.Thread(target=self.scan_worker, args=(self.session, crop, terms), daemon=True).start()

    def scan_worker(self, session, crop, terms):
        try:
            self.events.put(("scanned", session, *scan(crop, terms)))
        except Exception:
            log.exception("scan failed")
            # Fail closed: nothing was checked, so show both warnings and leave the boxes to the user.
            self.events.put(("scanned", session, [], 0, [], [OCR_FAILED, QR_FAILED]))

    def done(self):
        self.review = None
        self.busy = False
        self.listener.rehook()


def main():
    take_os_keys = "--keep-os-shortcuts" not in sys.argv[1:]
    APP_DIR.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(ERROR_LOG, encoding="utf-8", delay=True)
    handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
    log.addHandler(handler)
    # pythonw has no console; tracebacks (never captured text or images) go to error.log instead.
    sys.excepthook = lambda *exc: log.error("unhandled exception", exc_info=exc)
    threading.excepthook = lambda a: log.error("thread exception",
                                               exc_info=(a.exc_type, a.exc_value, a.exc_traceback))

    try:  # per-monitor DPI awareness: screen, Tk and image coordinates are all physical pixels
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except (AttributeError, OSError):
        pass

    events = queue.Queue()
    listener = KeyListener(events, take_os_keys)
    listener.start()
    listener.ready.wait()
    if not listener.ok:
        user32.MessageBoxW(None, "RedactShot is already running, or another app owns Ctrl+Shift+S.",
                           "RedactShot", MB_ICONWARNING | MB_TOPMOST)
        return 1

    try:
        load_terms()  # creates the commented template on first run
    except OSError:
        log.exception("could not create terms file")
    root = tk.Tk()
    root.withdraw()
    root.report_callback_exception = lambda *exc: log.error("Tk callback failed", exc_info=exc)
    app = App(root, events, listener)
    root.after(50, app.poll)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
