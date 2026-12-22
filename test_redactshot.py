"""Tests for RedactShot. Run with:  python test_redactshot.py

The detection tests feed hand-built OCR lines to detect(). The end-to-end tests render fake
AWS console screens with PIL, run the real Windows OCR, and check that every fake secret is
fully covered and unreadable after export. All values here are fake or AWS documentation examples.
"""
import logging
import re
import struct
import sys
import tempfile
import time
import traceback
from pathlib import Path

import win32clipboard
import zxingcpp
from PIL import Image, ImageDraw, ImageFont, ImageOps

import redactshot as rs

SIZE = (3000, 1000)


def line(text, x=10, y=10, char_w=8, h=14):
    """A fake OCR line: the words of `text` laid out left to right in a monospace grid."""
    words, pos = [], x
    for word in text.split():
        words.append((word, (pos, y, len(word) * char_w, h)))
        pos += (len(word) + 1) * char_w
    return words


def covered_words(lines, terms=()):
    """Every word whose box lies fully inside a detected redaction box."""
    boxes = rs.detect(lines, SIZE, terms)
    return [text for words in lines for text, (x, y, w, h) in words
            if any(b[0] <= x and x + w <= b[2] and b[1] <= y and y + h <= b[3] for b, _ in boxes)]


def hidden(text, terms=()):
    return covered_words([line(text)], terms)


def assert_hidden(text, expected=None, terms=()):
    got = hidden(text, terms)
    expected = text.split() if expected is None else expected
    assert got == expected, f"{text!r}: expected {expected}, got {got}"


def assert_clean(*texts):
    for text in texts:
        got = hidden(text)
        assert not got, f"{text!r} should stay readable, but {got} was redacted"


# --------------------------------------------------------------------------- detection rules

def test_access_key_id():
    assert_hidden("Key AKIAIOSFODNN7EXAMPLE active", ["AKIAIOSFODNN7EXAMPLE"])
    assert_hidden("AKIAlOSFODNN7EXAMPLE")  # OCR read I as l
    assert_hidden("ASIAY34FZKBOKMUTVV7A")
    assert_hidden("AKIAIOSFODNN7EXAMPL")    # OCR dropped a character
    reasons = [r for _, r in rs.detect([line("AKIAIOSFODNN7EXAMPLE")], SIZE)]
    assert any("access key" in r for r in reasons), reasons
    assert_clean("AKIA is the prefix of long-term keys")


def test_account_id():
    assert_hidden("123456789012")
    assert_hidden("Account 1234-5678-9012", ["1234-5678-9012"])
    assert_hidden("1234 - 5678 - 9012")      # OCR split one ID into five words
    assert_hidden("ID 1234 5678 9012", ["1234", "5678", "9012"])
    assert_hidden("1234567B9O12")            # OCR confusion: B for 8, O for 0
    assert_hidden("1234-S678-90l2")
    assert_hidden("https://123456789012.signin.aws.amazon.com/console")
    assert_clean("2026-11-25", "Created 2026-11-25 10:15:32", "us-east-1", "aws-hardening-lab-2026",
                 "console.aws.amazon.com/iam/home?region=us-east-1", "1732530000000",
                 "i-0abcd1234ef567890", "Page 1 of 12")


def test_arn():
    assert_hidden("arn:aws:iam::123456789012:root")
    assert_hidden("ARN arn:aws:s3:::my-bucket/logs/2026", ["arn:aws:s3:::my-bucket/logs/2026"])
    assert_hidden("arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess")
    assert_hidden("am:aws:iam::aws:policy/ReadOnlyAccess")  # OCR read rn as m
    # Seen live: OCR split an MFA ARN and the device name's tail stayed readable.
    assert_hidden("arn:aws:iam:: 123456789012:mfa/theo- main")
    assert_hidden("arn:aws:iam::123456789012:mfa/theo main")  # underscore dropped by OCR
    assert_hidden("arn : :123456789012 :role/Admin")  # OCR dropped "aws:iam"
    assert_clean("Learn: 12 lessons", "arn: see the glossary")
    # The cell ends at a column break; the next column stays readable.
    cell = line("arn:aws:iam::123456789012:mfa/theo main") + [("Applicable", (900, 10, 80, 14))]
    assert covered_words([cell]) == [text for text, _ in cell[:-1]], covered_words([cell])


def test_email():
    assert_hidden("Root user root@example.com", ["root@example.com"])
    assert_hidden("Contact theo.g+aws@mail.example.org", ["theo.g+aws@mail.example.org"])
    assert_clean("Sign in with email", "Version 2.0.1")


def test_public_ip():
    assert_hidden("Public IPv4 54.239.28.85", ["54.239.28.85"])
    assert_hidden("Allow 203.0.113.0/24", [])  # documentation range is not global
    assert_hidden("Endpoint 52.94.236.248/32", ["52.94.236.248/32"])
    assert_clean("VPC CIDR 10.0.0.0/16", "172.31.0.0/16", "192.168.1.10", "127.0.0.1",
                 "0.0.0.0/0", "169.254.169.254", "Version 10.0.19045.1234")


def test_phone():
    assert_hidden("Phone +1 206-555-0100", ["+1", "206-555-0100"])
    assert_hidden("Call (206) 555-0100", ["(206)", "555-0100"])
    assert_hidden("+63 917 123 4567")
    assert_hidden("206-555-0100")
    assert_clean("2026-11-25", "10:15:32", "UTC+08:00", "Nov 25, 2026, 10:15 (UTC+08:00)", "v1.2.3")


def test_secrets_and_tokens():
    secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"  # AWS documentation example
    assert_hidden(f"Secret {secret_key}", [secret_key])
    assert_hidden("wJaIrXUtnFEMl/K7MDENG/bPxRfiCYEXAMPLEKEY")  # as OCR actually read it
    assert_hidden("bPxRfiCYEXAMPLEKEY")  # digit-free fragment if OCR splits at a slash
    assert_hidden("79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be")  # canonical user ID
    assert_hidden("IQoJb3JpZ2luX2VjEJr//////////wEaCXVzLWVhc3QtMSJGMEQCIBx")  # session token start
    assert_hidden("Secret: JBSWY3DPEHPK3PXP", ["JBSWY3DPEHPK3PXP"])  # virtual MFA seed
    assert_hidden("1f:51:ae:28:bf:89:e9:d8:1f:25:5d:37:2d:7d:b8:ca")  # key fingerprint
    assert_hidden("1f:51:ae:28 :bf:89:e9:d8:1f:25")  # with an OCR-inserted space
    assert_clean("AmazonEC2FullAccess", "AmazonS3ReadOnlyAccess", "CloudWatchLogsFullAccess",
                 "IAMUserChangePassword", "AWSServiceRoleForSupport", "Securitycredentials",
                 "/var/lib/docker2/overlay2", "Create access key", "Password", "Security credentials",
                 "Retrieve access keys", "Multi-factor authentication (MFA)", "10:15:32",
                 "aa:bb:cc:dd:ee:ff")


def test_label_same_line():
    assert_hidden("Account name theo-security-lab", ["theo-security-lab"])
    assert_hidden("Account name: theo lab", ["theo", "lab"])
    assert_hidden("Session token value-without-pattern", ["value-without-pattern"])
    assert_hidden("Public IPv4 5423928.85", ["5423928.85"])  # OCR dropped the dots
    # A column break (wide gap) is not "right of the label".
    header = line("Access key ID") + [("Created", (600, 10, 56, 14))]
    assert covered_words([header]) == [], covered_words([header])


def test_label_below():
    label = line("Canonical user ID", y=10)
    value = line("plain value", y=32)
    far = line("Other text", y=200)
    elsewhere = line("unrelated", x=900, y=32)
    assert covered_words([label, value, far, elsewhere]) == ["plain", "value"]
    # Only the nearest line below counts.
    assert covered_words([line("Account name", y=10), line("first", y=30), line("second", y=36)]) == ["first"]
    # Generic labels are not labels: a button followed by text stays readable.
    assert covered_words([line("Create access key", y=10), line("Your keys", y=30)]) == []
    assert covered_words([line("AWS account ID", y=10), line("plain value", y=32)]) == ["plain", "value"]


def test_label_words_in_prose_are_not_labels():
    # Seen live: this IAM help sentence was blacked out because it contains "MFA device."
    assert_clean("Use MFA to increase the security of your AWS environment. Signing in with MFA requires "
                 "an authentication code from an MFA device. Each user can have a maximum of 8 MFA devices",
                 "Sign in with your account ID or alias", "MFA device. Each user can have up to 8")
    wrapped = [line("an authentication code from an MFA device", y=10), line("Each user can have", y=30)]
    assert covered_words(wrapped) == [], covered_words(wrapped)


def test_labelled_value_redacted_everywhere():
    # Seen live: the account name was caught under "Account name" but not in the account menu.
    lines = [line("acme-docs-lab root", x=1200, y=5), line("Account name", y=100), line("acme-docs-lab", y=122)]
    assert covered_words(lines) == ["acme-docs-lab", "acme-docs-lab"], covered_words(lines)
    assert covered_words([line("acme-docs-lab", y=5)]) == []  # no label in the frame, nothing to learn


def test_user_terms():
    assert_hidden("Bucket theo-securlty-lab ok", ["theo-securlty-lab"], terms=["theo-security-lab"])
    assert_hidden("Owner Theodore Garcia admin", ["Theodore", "Garcia"], terms=["Theodore Garcia"])
    assert_hidden("theolab-prod-bucket", terms=["theolab"])
    assert_hidden("Account 1l1122223333", ["1l1122223333"], terms=["111122223333"])
    assert_hidden("label lab", ["lab"], terms=["lab"])  # short terms match whole words only
    assert_clean("Nothing to see here")
    assert hidden("Owner Theodore Garcia admin", terms=["# comment"]) == []


def test_boxes_padded_and_clamped():
    boxes = rs.detect([[("123456789012", (1, 1, 90, 14))]], (80, 12))
    assert boxes == [((0, 0, 79, 11), "AWS account ID")], boxes
    (x0, y0, x1, y1), _ = rs.detect([line("123456789012", x=100, y=100)], SIZE)[0]
    assert (x0, y0, x1, y1) == (100 - rs.PAD, 100 - rs.PAD, 196 + rs.PAD, 114 + rs.PAD)


def test_merge_boxes():
    merged = rs.merge_boxes([((10, 10, 100, 30), "ARN"), ((12, 11, 101, 31), "AWS account ID"),
                             ((300, 10, 400, 30), "email address")])
    assert merged == [((10, 10, 101, 31), "ARN, AWS account ID"),
                      ((300, 10, 400, 30), "email address")], merged


def test_ocr_text():
    lines = [line("Account ID 1234 5678 9012 Region us-east-1"), line("Status Active", y=40)]
    secret = (8 * 11 + 10, 0, 8 * 25 + 10, 30)  # covers "1234 5678 9012"
    assert rs.ocr_text(lines, [secret]) == "Account ID [redacted] Region us-east-1\nStatus Active"
    assert rs.ocr_text(lines, []) == "Account ID 1234 5678 9012 Region us-east-1\nStatus Active"
    assert rs.ocr_text([], [secret]) == ""


def test_ocr_passes():
    def scales(size):
        return [scale for scale, _ in rs.ocr_passes(size, 10000)]
    assert scales((1920, 1080)) == [1.5, 2.0, 3.0, 3.5]
    assert scales((4000, 1000)) == [1.5, 2.0, 2.5, 2.5]  # capped, but still two different filters
    assert set(scales((12000, 1000))) == {10000 / 12000}


def test_join_rows():
    # As the engine returned it from a dense table: one account ID as two lines, last half first.
    split = [line("Status Active", y=60), line("3251-7158", x=50), line("1414-", x=10)]
    assert covered_words(split) == []
    joined = rs.join_rows(split)
    assert [[text for text, _ in words] for words in joined] == [["Status", "Active"], ["1414-3251-7158"]], joined
    assert covered_words(joined) == ["1414-3251-7158"]
    # The next column and the next row stay separate, and real spaces stay spaces.
    apart = [line("Access key ID"), line("Created on", x=400), line("AKIA", y=30)]
    assert rs.join_rows(apart) == apart


def test_fill_gaps():
    first = [line("Access key ID"), line("Created 2026-11-25", y=40)]
    second = [line("Access key ID AKIAIOSFODNN7EXAMPLE"), line("Region us-east-1", y=25)]
    filled = rs.fill_gaps(first, [second], SIZE)
    assert rs.ocr_text(filled, []) == "Access key ID AKIAIOSFODNN7EXAMPLE\nRegion us-east-1\nCreated 2026-11-25"
    # Without the missing value, the label rule blacked out the harmless line below it.
    assert covered_words(filled) == ["AKIAIOSFODNN7EXAMPLE"], covered_words(filled)
    assert first == [line("Access key ID"), line("Created 2026-11-25", y=40)]  # the run itself is unchanged


def test_terms_file_template():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "RedactShot" / "terms.txt"
        assert rs.load_terms(path) == []
        assert "Never put secret access keys" in path.read_text(encoding="utf-8")
        path.write_text("# comment\n111122223333\n\n  root@example.com  \n", encoding="utf-8")
        assert rs.load_terms(path) == ["111122223333", "root@example.com"]


def test_render_is_solid_and_leaves_crop_alone():
    crop = Image.new("RGB", (50, 20), "white")
    out = rs.render(crop, [(5, 5, 9, 9)])
    assert out.getpixel((5, 5)) == out.getpixel((9, 9)) == (0, 0, 0)
    assert out.getpixel((10, 10)) == (255, 255, 255)
    assert crop.getextrema() == ((255, 255),) * 3


# --------------------------------------------------------------------------- end to end with real OCR

LIGHT = ((255, 255, 255), (16, 24, 32), (0, 115, 187))
DARK = ((15, 20, 26), (230, 233, 236), (66, 184, 255))


def test_fill_colors():
    for page in ((255, 255, 255), (15, 27, 42)):  # light and dark console backgrounds
        img = Image.new("RGB", (120, 40), page)
        ImageDraw.Draw(img).text((20, 12), "AKIAIOSFODNN7EXAMPLE", fill=(200, 30, 30))
        box = (18, 10, 110, 26)
        for fill, expected in (("match", page), ("#123456", (0x12, 0x34, 0x56)), ("black", (0, 0, 0))):
            out = rs.render(img, [box], fill)
            colors = out.crop((box[0], box[1], box[2] + 1, box[3] + 1)).getcolors()
            assert colors == [(colors[0][0], expected)], (fill, page, colors)  # one flat colour, text gone
    assert rs.match_color(Image.new("RGB", (4, 4), (9, 9, 9)), (0, 0, 3, 3)) == (0, 0, 0)  # no ring: black


def console_screen(theme, font_file, size):
    """A fake AWS security-credentials page. Returns (image, {secret: bbox}, harmless words)."""
    bg, fg, accent = theme
    img = Image.new("RGB", (980, 420), bg)
    draw = ImageDraw.Draw(img)
    font = ImageFont.truetype(rf"C:\Windows\Fonts\{font_file}", size)
    bold_file = {"segoeui.ttf": "segoeuib.ttf", "arial.ttf": "arialbd.ttf",
                 "tahoma.ttf": "tahomabd.ttf", "verdana.ttf": "verdanab.ttf"}[font_file]
    bold = ImageFont.truetype(rf"C:\Windows\Fonts\{bold_file}", size + 2)
    secrets = {}

    def text(x, y, label, value=None, color=fg, f=font):
        draw.text((x, y), label, fill=color, font=f)
        if value is not None:
            vx = x + draw.textlength(label + " ", font=f)
            draw.text((vx, y), value, fill=color, font=f)
            secrets[value] = draw.textbbox((vx, y), value, font=f)

    text(20, 14, "My security credentials (root user)", f=bold)
    draw.rounded_rectangle((690, 10, 860, 38), 6, outline=accent, width=2)
    text(708, 15, "Create access key", color=accent)
    text(20, 60, "Access key ID")
    text(320, 60, "Created")
    text(480, 60, "Status")
    text(20, 84, "", "AKIAIOSFODNN7EXAMPLE")
    text(320, 84, "2026-11-25")
    text(480, 84, "Active")
    text(20, 130, "Secret access key")
    text(20, 154, "", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    text(20, 200, "Account ID", "1234-5678-9012")
    text(480, 200, "Region us-east-1")
    text(20, 236, "ARN")
    text(20, 258, "", "arn:aws:iam::123456789012:root")
    text(20, 304, "Root user email", "root@example.com")
    text(20, 340, "Public IPv4", "54.239.28.85")
    text(480, 340, "VPC CIDR 10.0.0.0/16")
    text(20, 380, "Delete", color=accent)
    text(120, 380, "Deactivate", color=accent)
    # draw.text with an empty label still offsets by a space; recompute those bboxes exactly.
    for value, (x, y) in (("AKIAIOSFODNN7EXAMPLE", (20, 84)),
                          ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", (20, 154)),
                          ("arn:aws:iam::123456789012:root", (20, 258))):
        secrets[value] = draw.textbbox((x + draw.textlength(" ", font=font), y), value, font=font)
    harmless = ["security", "credentials", "create", "created", "status", "active", "secret",
                "region", "delete", "deactivate", "2026-11-25", "10.0.0.0/16"]
    return img, secrets, harmless


# Normalised fragments of each fake secret, chosen to avoid letters OCR confuses (I/l), so the
# check cannot pass just because OCR misspelled a value.
FORBIDDEN = ["osfodnn7", "k7mdeng", "bpxrfi", "examplekey", "123456789012", "root@example",
             "54.239.28.85", "arnaws"]


def readable_text(img):
    """Everything OCR can read in an image, at 1x and every scan scale, normalised."""
    lines = [ln for scale in (1.0, *(scale for scale, _ in rs.OCR_PASSES)) for ln in rs.ocr_lines(img, scale)]
    return lines, " ".join(rs._norm(" ".join(t for t, _ in ln)) + "|" for ln in lines)


def test_end_to_end_with_real_ocr():
    variants = [(LIGHT, "segoeui.ttf", 14), (DARK, "segoeui.ttf", 13),
                (LIGHT, "arial.ttf", 15), (DARK, "arial.ttf", 16)]
    for theme, font_file, size in variants:
        name = f"{'light' if theme is LIGHT else 'dark'} {font_file} {size}px"
        img, secrets, harmless = console_screen(theme, font_file, size)
        boxes, seconds, lines = rs.scan(img)
        shown = rs.ocr_text(lines, [rect for rect, _ in boxes])
        leaked = [secret for secret in FORBIDDEN if secret in rs._norm(shown)]
        assert not leaked, f"{name}: Text view shows {leaked}"  # it hides what the image hides
        assert "[redacted]" in shown and "credentials" in shown, shown[:200]
        print(f"    {name}: {len(boxes)} boxes, scanned in {seconds:.2f} s")

        mask = Image.new("L", img.size, 0)
        mask_draw = ImageDraw.Draw(mask)
        for rect, _ in boxes:
            mask_draw.rectangle(rect, fill=255)
        for value, bbox in secrets.items():
            assert mask.crop(bbox).getextrema() == (255, 255), f"{name}: {value} not fully covered"

        # Control: OCR can read every fragment before redaction, so its absence afterwards means something.
        _, before = readable_text(img)
        unreadable = [secret for secret in FORBIDDEN if secret not in before]
        assert not unreadable, f"{name}: control failed, OCR cannot read {unreadable} even before redaction"

        exported = rs.render(img, [rect for rect, _ in boxes])
        lines, text = readable_text(exported)
        for secret in FORBIDDEN:
            assert secret not in text, f"{name}: '{secret}' still readable after export"
        for words in lines:
            fixed = rs._fix_digits(" ".join(t for t, _ in words))
            assert not re.search(r"\d{12}", fixed.replace("-", "").replace(" ", "")), \
                f"{name}: 12-digit run readable"
        missing = [w for w in harmless if rs._norm(w) not in text]
        assert len(missing) <= 1, f"{name}: harmless text over-redacted: {missing}"


def test_slashed_zero_read_as_zero():
    # OCR returns a slashed zero as the letter O-slash; with no label nearby, only the
    # account-ID rule can catch this, and it needs real digits.
    font = ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 15)
    img = Image.new("RGB", (520, 40), "white")
    draw = ImageDraw.Draw(img)
    value = "123\u00d8-456\u00d8-789\u00d8"
    draw.text((10, 10), "Billing " + value, fill="black", font=font)
    bbox = draw.textbbox((10 + draw.textlength("Billing ", font=font), 10), value, font=font)
    boxes, _, lines = rs.scan(img)
    text = rs.ocr_text(lines, [])
    assert "\u00d8" not in text and "1230" in text, ascii(text)
    assert any(r[0] <= bbox[0] and r[2] >= bbox[2] and "account ID" in reason for r, reason in boxes), boxes


def text_image(text, size, crop=None, font_file="segoeui.ttf"):
    """One line of dark text on white; crop keeps only that many pixels around it."""
    font = ImageFont.truetype(rf"C:\Windows\Fonts\{font_file}", size)
    img = Image.new("RGB", (700, 200), "white")
    ImageDraw.Draw(img).text((20, 90), text, fill="black", font=font)
    if crop is None:
        return img
    x0, y0, x1, y1 = ImageOps.invert(img.convert("L")).getbbox()
    return img.crop((x0 - crop, y0 - crop, x1 + crop, y1 + crop))


def test_tight_single_line_crops():
    # The engine read nothing, or fragments, in crops a line high, so the value stayed visible.
    for text in ("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "1234-5678-9012", "AKIAIOSFODNN7EXAMPLE"):
        for size, crop in ((12, 0), (14, 2), (16, 5)):
            img = text_image(text, size, crop)
            boxes, _, lines = rs.scan(img)
            covered = [(r[0] <= crop and r[1] <= crop and r[2] >= img.width - 1 - crop
                        and r[3] >= img.height - 1 - crop) for r, _ in boxes]
            assert any(covered), (text, size, crop, img.size, boxes, lines)


def test_cover_word():
    img = Image.new("L", (1000, 40), 255)
    draw = ImageDraw.Draw(img)
    for x in [*range(20, 200, 4), *range(210, 300, 4)]:  # two "words" of strokes with a 10-pixel gap
        draw.line((x, 12, x, 24), fill=0)
    assert rs.cover_word(img, (17, 9, 60, 27)) == (17, 9, 196 + rs.PAD, 27)  # to the end of the first word
    assert rs.cover_word(img, (207, 9, 301, 27)) == (207, 9, 301, 27)  # already whole
    draw.line((0, 18, 999, 18), fill=0)  # a ruled line has no gap to stop at, so nothing is widened
    assert rs.cover_word(img, (500, 9, 560, 27)) == (500, 9, 560, 27)


def test_value_the_engine_stops_reading_is_covered():
    # In every pass the engine returns only "arn:aws:iam." for most of these rows.
    font = ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 13)
    img = Image.new("RGB", (900, 420), "white")
    draw = ImageDraw.Draw(img)
    rects = []
    for i in range(12):
        value = f"arn:aws:iam::{111122223333 + 11111 * i}:role/Admin"
        y = 20 + 24.7 * i
        draw.text((20, y), "deploy-bot", fill="black", font=font)
        draw.text((300, y), value, fill="black", font=font)
        rects.append(draw.textbbox((300, y), value, font=font))
    boxes, _, _ = rs.scan(img)
    mask = Image.new("L", img.size, 0)
    for rect, _ in boxes:
        ImageDraw.Draw(mask).rectangle(rect, fill=255)
    missed = [i for i, rect in enumerate(rects) if mask.crop(rect).getextrema() != (255, 255)]
    assert not missed, missed


# --------------------------------------------------------------------------- QR codes

LINK = "https://example.com/docs/start?utm_source=poster&page=2"
MFA_SEED = "otpauth://totp/Example:root?secret=JBSWY3DPEHPK3PXP&issuer=Example"
QR = zxingcpp.BarcodeFormat.QRCode


def qr_screen(codes, theme=LIGHT, size=(760, 330)):
    """Codes given as (payload, x, y, pixels per square) under a line of ordinary page text."""
    bg, fg, _ = theme
    img = Image.new("RGB", size, bg)
    ImageDraw.Draw(img).text((20, 12), "Scan the code to continue", fill=fg,
                             font=ImageFont.truetype(r"C:\Windows\Fonts\segoeui.ttf", 15))
    for payload, x, y, scale in codes:
        code = Image.fromarray(zxingcpp.create_barcode(payload, QR).to_image(scale=scale)).convert("L")
        img.paste(ImageOps.colorize(code, fg, bg), (x, y))
    return img


def readable_codes(img):
    return [code.text for code in zxingcpp.read_barcodes(img, formats=QR)]


def test_qr_link_in_text():
    for theme, scale in ((LIGHT, 4), (DARK, 4), (LIGHT, 2), (DARK, 2)):
        img = qr_screen([(LINK, 20, 50, scale)], theme)
        boxes, _, lines = rs.scan(img)
        assert boxes == [], boxes
        # Exactly the caption and the link: nothing OCR made up from the squares.
        assert rs.ocr_text(lines, []).splitlines() == ["Scan the code to continue", LINK], lines
        assert readable_codes(rs.render(img, [])) == [LINK]


def test_qr_with_mfa_seed_is_redacted():
    for theme in (LIGHT, DARK):
        img = qr_screen([(MFA_SEED, 20, 50, 4)], theme)
        assert readable_codes(img) == [MFA_SEED]  # control: it can be read before redaction
        boxes, _, lines = rs.scan(img)
        rects = [rect for rect, _ in boxes]
        assert len(boxes) == 1 and "MFA seed in QR code" in boxes[0][1], boxes
        exported = rs.render(img, rects)
        assert readable_codes(exported) == []
        x, y, w, h = lines[-1][0][1]
        assert exported.crop((x, y, x + w, y + h)).getextrema() == ((0, 0),) * 3  # no square left at all
        shown = rs.ocr_text(lines, rects)
        assert "otpauth" not in shown and "JBSWY3DPEHPK3PXP" not in shown, shown
        assert shown.splitlines()[-1] == "[redacted]", shown
        assert MFA_SEED in rs.ocr_text(lines, [])  # box turned off: the text follows


def test_several_qr_codes_and_none():
    img = qr_screen([(LINK, 20, 50, 3), (MFA_SEED, 250, 50, 3), ("https://example.org/b", 520, 50, 4)])
    boxes, _, lines = rs.scan(img)
    shown = rs.ocr_text(lines, [rect for rect, _ in boxes]).splitlines()
    assert len(boxes) == 1 and sorted(shown[-3:]) == ["[redacted]", LINK, "https://example.org/b"], shown
    assert sorted(readable_codes(rs.render(img, [rect for rect, _ in boxes]))) == [LINK, "https://example.org/b"]
    assert rs.read_qr_codes(qr_screen([])) == []


def test_qr_payload_rules():
    def reasons(payload, terms=()):
        return rs.qr_reasons(rs.clean_payload(payload), terms)
    for payload in (MFA_SEED, "OTPAUTH-MIGRATION://offline?data=CjEKCkhlbGxv", "WIFI:T:WPA;S:Lab;P:hunter2;;",
                    "wifi:P:hunter2;S:Lab;;", "https://example.com/login?token=abc123",
                    "https://example.com/j/5551234?pwd=Zm9vYmFy", "https://example.com/#access_token=abc",
                    "https://example.com/r?u=https%3A%2F%2Fexample.org%2F%3Ftoken%3Dabc123",
                    "https://example.com/r?u=https%253A%252F%252Fexample.org%252F%253Fapi_key%253Dabc123",
                    "https://example.com/cb?state=9f8a7b6c5d4e3f2a1b0c", "Server: lab\nPassword: hunter2\n",
                    '{"user": "lab", "secret": "x9"}', "AKIAIOSFODNN7EXAMPLE",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "arn:aws:iam::123456789012:role/Admin",
                    "https://123456789012.signin.aws.amazon.com/console", "https://lab:hunter2@example.com/",
                    "mailto:root@example.com", "mailto:root%40example.com", "tel:+12065550100",
                    "BEGIN:VCARD\nFN:Lab\nEMAIL:root@example.com\nEND:VCARD",
                    "AKIAIOSF\u200bODNN7EXAMPLE"):  # split by a zero-width character
        assert reasons(payload), f"{payload!r} should be redacted"
    for payload in (LINK, "https://example.com", "http://example.com/a/b.html#section-2",
                    "https://docs.example.com/forms/d/e/1FAIpQLSdXk3vT9mZ2bQ7rN5cW8yH4jL6pA0sD/viewform",
                    "https://example.com/watch?v=dQw4w9WgXcQ&t=42", "https://example.com/?utm_campaign=autumnfestival2026",
                    "https://example.com/reset-password?lang=en", "https://example.com/?author=lab&keyword=aws",
                    "https://example.com/search?q=cloud+security+engineer+jobs", "WIFI:T:nopass;S:Cafe Guest;;",
                    "https://example.com/r?u=https%3A%2F%2Fexample.org%2Fdocs", "Table 12", ""):
        assert not reasons(payload), f"{payload!r} should stay readable: {reasons(payload)}"
    assert reasons("https://example.com/lab/start", ["lab"]) == {"user term"}
    assert reasons("https://theosecuritylab.example.com", ["theosecuritylab"]) == {"user term"}


def test_qr_payload_cannot_spoof_the_text():
    # The right-to-left override would display this as a link that ends in "moc.elpmaxe".
    assert rs.clean_payload("https://evil.example/\u202eexample.com\u2066\u200b\x07") == \
        "https://evil.example/example.com"
    assert rs.clean_payload("a\r\nb\u2028c\td\0") == "a b c d"  # one line, so it cannot fake other lines


def test_qr_failure_is_logged_without_content():
    img = qr_screen([(LINK, 20, 50, 4)])
    records, original = [], zxingcpp.read_barcodes
    handler = logging.Handler()
    handler.emit = lambda record: records.append(record.getMessage())

    def broken(*_args, **_kwargs):
        raise RuntimeError(LINK)
    rs.log.addHandler(handler)
    zxingcpp.read_barcodes = broken
    try:
        _, _, lines = rs.scan(img)
    finally:
        zxingcpp.read_barcodes = original
        rs.log.removeHandler(handler)
    assert "Scan the code" in rs.ocr_text(lines, [])  # OCR still ran
    assert records == ["QR decoding failed: RuntimeError"], records


def png_chunks(path):
    data = Path(path).read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    chunks, pos = [], 8
    while pos < len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        chunks.append(kind.decode())
        pos += 12 + length
    return chunks


def test_saved_png_has_no_metadata():
    img, _, _ = console_screen(LIGHT, "segoeui.ttf", 14)
    img.info["dpi"] = (96, 96)  # pretend the source carried metadata
    img.info["icc_profile"] = b"fake"
    with tempfile.TemporaryDirectory() as tmp:
        first = rs.save_png(rs.render(img, [(0, 0, 10, 10)]), tmp)
        second = rs.save_png(rs.render(img, []), tmp)
        assert first != second and first.name.startswith("redactshot_") and first.suffix == ".png"
        assert re.fullmatch(r"redactshot_\d{8}_\d{6}(-\d+)?\.png", second.name), second.name
        chunks = png_chunks(first)
        assert chunks[0] == "IHDR" and chunks[-1] == "IEND", chunks
        assert set(chunks) <= {"IHDR", "IDAT", "IEND", "pHYs", "sRGB", "gAMA"}, chunks
        assert Image.open(first).size == img.size


def test_clipboard_round_trip():
    win32clipboard.OpenClipboard()
    try:  # keep the user's clipboard text, if any, and put it back afterwards
        saved = (win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
                 if win32clipboard.IsClipboardFormatAvailable(win32clipboard.CF_UNICODETEXT) else None)
    finally:
        win32clipboard.CloseClipboard()
    img = Image.new("RGB", (123, 45), "white")
    try:
        rs.copy_to_clipboard(img)
        win32clipboard.OpenClipboard()
        try:
            dib = win32clipboard.GetClipboardData(win32clipboard.CF_DIB)
            history = win32clipboard.GetClipboardData(
                win32clipboard.RegisterClipboardFormat("CanIncludeInClipboardHistory"))
            cloud = win32clipboard.GetClipboardData(
                win32clipboard.RegisterClipboardFormat("CanUploadToCloudClipboard"))
        finally:
            win32clipboard.CloseClipboard()
        width, height = struct.unpack("<ii", dib[4:12])
        assert (width, abs(height)) == img.size, (width, height)
        assert history[:4] == cloud[:4] == b"\0\0\0\0", (history, cloud)
        rs.copy_text_to_clipboard("Region us-east-1")
        win32clipboard.OpenClipboard()
        try:
            text = win32clipboard.GetClipboardData(win32clipboard.CF_UNICODETEXT)
            history = win32clipboard.GetClipboardData(
                win32clipboard.RegisterClipboardFormat("CanIncludeInClipboardHistory"))
        finally:
            win32clipboard.CloseClipboard()
        assert text == "Region us-east-1" and history[:4] == b"\0\0\0\0", (text, history)
    finally:
        win32clipboard.OpenClipboard()
        try:
            win32clipboard.EmptyClipboard()
            if saved is not None:
                win32clipboard.SetClipboardText(saved, win32clipboard.CF_UNICODETEXT)
        finally:
            win32clipboard.CloseClipboard()


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in list(globals().items()) if name.startswith("test_") and callable(fn)]
    failed = 0
    for name, fn in tests:
        start = time.perf_counter()
        try:
            fn()
            print(f"PASS {name} ({time.perf_counter() - start:.2f} s)")
        except Exception:
            failed += 1
            print(f"FAIL {name}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
