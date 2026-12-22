"""RedactShot: a region screenshot tool that blacks out credentials before the image leaves memory.

Press Ctrl+Shift+S (and, unless --keep-os-shortcuts is given, Win+Shift+S or PrintScreen),
drag a region, and RedactShot finds sensitive text with on-device Windows OCR. A review
window shows the result exactly as it will be exported; adjust the boxes, then copy or save.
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
from PIL import Image, ImageColor, ImageDraw, ImageEnhance, ImageGrab, ImageOps, ImageTk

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
    for i, (text, _) in enumerate(words):
        # The whole word must be key-like. Hyphenated resource IDs (i-0abc..., vol-...) are not
        # secrets and are everywhere in console screenshots, so they stay readable.
        token = _EDGE_PUNCT_RE.sub("", text)
        if _TOKEN_RE.fullmatch(token) and _looks_like_secret(token):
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


def _boxes_for(lines, hits, size):
    """One padded, clamped box per run of hit words; overlapping hits on a line become one box."""
    merged = []
    for li, a, b, reason in sorted(hits):
        if merged and merged[-1][0] == li and a <= merged[-1][2]:
            _, a0, b0, reasons = merged[-1]
            merged[-1] = (li, a0, max(b, b0), reasons | {reason})
        else:
            merged.append((li, a, b, {reason}))
    width, height = size
    boxes = []
    for li, a, b, reasons in merged:
        rects = [rect for _, rect in lines[li][a:b + 1]]
        x0 = max(0, math.floor(min(r[0] for r in rects) - PAD))
        y0 = max(0, math.floor(min(r[1] for r in rects) - PAD))
        x1 = min(width - 1, math.ceil(max(r[0] + r[2] for r in rects) + PAD))
        y1 = min(height - 1, math.ceil(max(r[1] + r[3] for r in rects) + PAD))
        boxes.append(((x0, y0, x1, y1), ", ".join(sorted(reasons))))
    return boxes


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
    hits = list(labelled)
    for li, words in enumerate(lines):
        hits += [(li, a, b, reason) for a, b, reason in _pattern_hits(words)]
        hits += [(li, a, b, "user term") for a, b in _term_hits(words, terms)]
        hits += [(li, a, b, "same value as a labelled field") for a, b in _term_hits(words, found)]
    return _boxes_for(lines, hits, size)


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
    """A box over the whole code for every payload that must be hidden, in the format of detect()."""
    boxes = []
    for code in codes:
        reasons = qr_reasons(code[0], terms)
        if reasons:
            boxes += _boxes_for([[code]], [(0, 0, 0, f"{reason} in QR code") for reason in reasons], size)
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


def read_qr_codes(img):
    """Every QR code in the image as (cleaned payload, (x, y, w, h))."""
    try:
        import zxingcpp
        codes = []
        for code in zxingcpp.read_barcodes(img.convert("RGB"), formats=zxingcpp.BarcodeFormat.QRCode,
                                           text_mode=zxingcpp.TextMode.Plain):
            corners = (code.position.top_left, code.position.top_right,
                       code.position.bottom_right, code.position.bottom_left)
            xs, ys = [c.x for c in corners], [c.y for c in corners]
            codes.append((clean_payload(code.text), (min(xs), min(ys), max(xs) - min(xs), max(ys) - min(ys))))
        return codes
    except Exception as exc:  # text redaction must still run; only the error type, never the content
        log.error("QR decoding failed: %s", type(exc).__name__)
        return []


def cover_word(grey, rect):
    """Widen a detected box to the right end of the printed word it sits on.

    The engine sometimes reads only the start of a value: "arn:aws:iam." with the account ID after it
    left out in every pass. The pixels still show the word going on, so follow them to the next gap.
    Only to the right: in small fonts a box growing left can jump the space and cover the label.
    """
    x0, y0, x1, y1 = rect
    top, bottom = max(0, y0 + PAD - 1), min(grey.height, y1 - PAD + 2)  # one row past the letters, so a
    height = max(1, bottom - top - 2)  # tall stroke does not look like a blank column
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


def scan(img, terms=()):
    """OCR in every pass, read QR codes, and detect; returns (merged boxes, seconds, lines).

    lines, for the Text view, is the OCR run that read the most characters, with its gaps filled from
    the others, plus one line per QR code.
    """
    start = time.perf_counter()
    runs = [join_rows(lines) for lines in asyncio.run(_recognize_all(img))]
    runs = [fill_gaps(run, runs[:i] + runs[i + 1:], img.size) for i, run in enumerate(runs)]
    grey = img.convert("L")
    boxes = [(cover_word(grey, rect), reason) for lines in runs for rect, reason in detect(lines, img.size, terms)]
    best = max(runs, key=lambda lines: sum(len(text) for words in lines for text, _ in words))
    codes = read_qr_codes(img)
    boxes += detect_qr(codes, img.size, terms)
    return merge_boxes(boxes), time.perf_counter() - start, add_qr_lines(best, codes)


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

LRESULT = ctypes.c_ssize_t  # pointer-sized; the default c_int return overflows on 64-bit
HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD), ("flags", wintypes.DWORD),
                ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]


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


def _pressed(vk):
    return bool(user32.GetAsyncKeyState(vk) & 0x8000)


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
    ("trigger",) on a queue that the Tk thread polls.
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
                self.events.put(("trigger",))
            if win:
                # With the combo swallowed, Windows would see a lone Win tap on release and open
                # Start. A dummy key in between stops that (the AutoHotkey "mask key" trick).
                user32.keybd_event(VK_MASK, 0, 0, 0)
                user32.keybd_event(VK_MASK, 0, KEYEVENTF_KEYUP, 0)
            return True
        return False


# --------------------------------------------------------------------------- windows

class CaptureOverlay:
    """Full-screen, dimmed, frozen copy of the desktop. Drag to pick a region; Esc, right-click
    or a click without a drag cancels."""

    def __init__(self, root, shot, origin, on_done):
        self.shot, self.on_done, self.start = shot, on_done, None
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
        self.canvas.bind("<ButtonPress-1>", self.press)
        self.canvas.bind("<B1-Motion>", self.drag)
        self.canvas.bind("<ButtonRelease-1>", self.release)
        self.canvas.bind("<ButtonPress-3>", lambda _e: self.finish(None))
        self.win.bind("<Escape>", lambda _e: self.finish(None))
        bring_to_front(self.win)

    def _clamp(self, event):
        return (min(max(event.x, 0), self.shot.width), min(max(event.y, 0), self.shot.height))

    def press(self, event):
        self.start = self._clamp(event)

    def drag(self, event):
        if self.start:
            self.canvas.coords(self.rect, *self.start, *self._clamp(event))
            self.canvas.itemconfigure(self.rect, state="normal")

    def release(self, event):
        if not self.start:
            return
        (x0, y0), (x1, y1) = self.start, self._clamp(event)
        box = (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))
        too_small = box[2] - box[0] < 5 or box[3] - box[1] < 5  # a click, not a drag
        self.finish(None if too_small else self.shot.crop(box))

    def finish(self, crop):
        self.win.destroy()
        self.shot = self.photo = None  # the full-screen grab is no longer referenced
        self.on_done(crop)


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

        self.banner = tk.Label(self.win, bg=DANGER, fg="white", font=FONT, padx=12, pady=6,
                               text="OCR failed: nothing was auto-redacted. Draw boxes over anything sensitive.")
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

    def scan_done(self, found, seconds, lines, failed):
        if failed:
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
        self.settings = load_settings()

    def poll(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "trigger":
                    self.start_capture()
                elif event[0] == "scanned" and self.review and event[1] == self.session:
                    self.review.scan_done(*event[2:])
        except queue.Empty:
            pass
        except Exception:
            log.exception("event handling failed")
        finally:
            self.root.after(50, self.poll)

    def start_capture(self):
        if self.busy:
            return  # a capture or review is already open
        self.busy = True
        try:
            # Grab first, before any RedactShot window exists, so none of them ends up in the shot.
            shot = ImageGrab.grab(all_screens=True)
            origin = (user32.GetSystemMetrics(SM_XVIRTUALSCREEN), user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
            CaptureOverlay(self.root, shot, origin, self.region_selected)
        except Exception:
            log.exception("capture failed")
            self.done()

    def region_selected(self, crop):
        if crop is None:
            self.done()
            return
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
            boxes, seconds, lines = scan(crop, terms)
            self.events.put(("scanned", session, boxes, seconds, lines, False))
        except Exception:
            log.exception("OCR failed")
            self.events.put(("scanned", session, [], 0, [], True))  # fail closed: banner, manual boxes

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
