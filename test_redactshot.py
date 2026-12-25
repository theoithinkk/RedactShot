"""Tests for RedactShot. Run with:  python test_redactshot.py

The detection tests feed hand-built OCR lines to detect(). The end-to-end tests render fake
AWS console screens with PIL, run the real Windows OCR, and check that every fake secret is
fully covered and unreadable after export. All values here are fake or AWS documentation examples.
"""
import logging
import queue
import random
import re
import string
import struct
import sys
import tempfile
import time
import tkinter as tk
import traceback
from pathlib import Path
from types import SimpleNamespace

import win32clipboard
import zxingcpp
from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps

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
    for form in ("AWS_SECRET_ACCESS_KEY=%s", 'AWS_SECRET_ACCESS_KEY="%s"', "$env:AWS_SECRET_ACCESS_KEY='%s'",
                 "aws_secret_access_key=%s", "--from-literal=secret_key=%s", '"SecretAccessKey":"%s",'):
        assert_hidden(form % secret_key)  # no space before the value, so it is one word
    rng = random.Random(1)
    for _ in range(500):
        assert_hidden("AWS_SECRET_ACCESS_KEY=" + "".join(rng.choices(BASE64, k=40)))
    assert_clean("AWS_DEFAULT_REGION=ap-southeast-1", "AWS_PROFILE=administrator",
                 "--instance-ids=i-0abcd1234efgh5678", "LOG_DIR=/var/lib/docker2/overlay2", '"Status":"Active",',
                 "https://example.com/?page=AmazonEC2FullAccess")
    assert_hidden("1f:51:ae:28:bf:89:e9:d8:1f:25:5d:37:2d:7d:b8:ca")  # key fingerprint
    assert_hidden("1f:51:ae:28 :bf:89:e9:d8:1f:25")  # with an OCR-inserted space
    assert_clean("AmazonEC2FullAccess", "AmazonS3ReadOnlyAccess", "CloudWatchLogsFullAccess",
                 "IAMUserChangePassword", "AWSServiceRoleForSupport", "Securitycredentials",
                 "/var/lib/docker2/overlay2", "Create access key", "Password", "Security credentials",
                 "Retrieve access keys", "Multi-factor authentication (MFA)", "10:15:32",
                 "aa:bb:cc:dd:ee:ff")


# Fake tokens in their real formats. Every prefix is assembled from pieces, because repository secret scanners
# match on the literal text and would block a push that contains one.
UPPER36 = string.ascii_uppercase + string.digits
BASE62 = string.ascii_letters + string.digits
BASE64 = BASE62 + "+/"
JWT = ("ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "ey" + "JzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkphbmUgRG9lIn0",
       "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
PEM_BEGIN, PEM_END = ("-----%s RSA " % word + "PRIVATE" + " KEY-----" for word in ("BEGIN", "END"))


def fake_tokens(rng):
    def pick(alphabet, count):
        return "".join(rng.choices(alphabet, k=count))
    return {
        "GitHub token": "ghp" + "_" + pick(BASE62, 36),
        "GitHub fine-grained token": "github" + "_pat_" + pick(BASE62, 22) + "_" + pick(BASE62, 59),
        "Slack token": "xox" + "b-" + pick(string.digits, 12) + "-" + pick(string.digits, 13) + "-" + pick(BASE62, 24),
        "Slack app token": "xapp" + "-1-A" + pick(UPPER36, 10) + "-" + pick(string.digits, 13) + "-"
                           + pick("0123456789abcdef", 64),
        "Slack webhook URL": "https://hooks.slack" + ".com/services/T" + pick(UPPER36, 10) + "/B" + pick(UPPER36, 10)
                             + "/" + pick(BASE62, 24),
        "Google API key": "AI" + "zaSy" + pick(BASE62 + "-_", 33),
        "Google auth key": "AQ" + ".Ab" + pick(BASE62 + "-_", 48),
        "Google client secret": "GOC" + "SPX-" + pick(BASE62 + "-_", 28),
        "Google access token": "ya" + "29.a0" + pick(BASE62 + "-_", 100),
        "Azure access key": "Account" + "Key=" + pick(BASE64, 86) + "==",
        "Azure shared key": "SharedAccess" + "Key=" + pick(BASE64, 43) + "=",
        "Azure SAS signature": "&s" + "ig=" + pick(BASE62, 40) + "%2F" + pick(BASE62, 3) + "%3D",
        "Azure client secret": pick(BASE62, 3) + "8" + "Q~" + pick(BASE62 + "-_.~", 34),
        "JSON web token": ".".join(JWT),
    }


def fake_pem(rng, lines=10):
    body = ["".join(rng.choices(BASE64, k=64)) for _ in range(lines)] + ["".join(rng.choices(BASE64, k=10)) + "=="]
    return [PEM_BEGIN, *body, PEM_END]


def test_tokens_with_a_prefix():
    for seed in range(30):
        for name, token in fake_tokens(random.Random(seed)).items():
            assert_hidden(f"Value {token} rest", [token])
            assert rs.qr_reasons(token), f"{name} in a QR code"  # the same rules run on QR payloads
    tokens = fake_tokens(random.Random(1))
    # As OCR returns them: underscores lost, one token split into several words, I and l swapped.
    body = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF3hJ6"
    assert_hidden("gh" + f"p {body} ok", ["ghp", body])
    assert_hidden("gh" + f"p_{body[:9]} {body[9:20]} {body[20:]} ok", ["ghp_" + body[:9], body[9:20], body[20:]])
    assert_hidden("github" + f" pat 11{body[:20]} {body}{body[:20]}xyz ok",
                  ["github", "pat", "11" + body[:20], body + body[:20] + "xyz"])
    assert_hidden("Al" + "zaSy" + body[:33] + " ok", ["AlzaSy" + body[:33]])
    path = "corn/services/T0AB3CD4E5F/B0CD4EF5G6H/" + body[:24]
    assert_hidden(f"https://hooks.s1ack. {path} ok", ["https://hooks.s1ack.", path])
    header, payload, signature = JWT
    assert_hidden(f"Bearer {header} . {payload} {signature[:20]} {signature[20:]}",
                  [header, ".", payload, signature[:20], signature[20:]])
    assert_hidden("xapp" + "-1 -A0B1C2D3 E4F-1234567890123-" + "0a1b2c3d4e5f" * 4 + " ok",
                  ["xapp-1", "-A0B1C2D3", "E4F-1234567890123-" + "0a1b2c3d4e5f" * 4])
    # The prefix misread altogether: what is left is still a long random word.
    assert_hidden(tokens["Google API key"].replace("AIza", "Ai2a"))
    # The reason names the kind of token.
    reasons = rs.detect([line(tokens["GitHub token"])], SIZE)[0][1]
    assert "GitHub token" in reasons, reasons


def test_token_near_misses():
    github = "ghp" + "_"
    assert_clean(f"Classic tokens start with {github} and are 40 characters long", github + "x" * 36,
                 "GitHub PAT expires 2026-11-25", "github pat documentation 2026", "ghostwriter2026 ghosts gopher",
                 "Keys start with AIza and have 39 characters", "AIza 39-character keys", "Shota Aizawa 2026",
                 "Set SLACK_TOKEN=xoxb-your-token-here", "https://hooks.slack.com/services/... goes here",
                 "ya29. prefix", "AccountKey=<your key>", "sig = hashlib.sha256(data).hexdigest()",
                 "eyJ is how a JSON web token starts", "commit 3f2a9c81d4e5", "72f988bf-86f1-41af-91ab-2d7cd011db47",
                 "Screenshot_2026-11-25_at_10.15.32_AM.png", "Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf",
                 "AmazonEC2ContainerRegistryReadOnly-v2", "S3-Outposts_GetBucketACL-2006-03-01",
                 "Win32_OperatingSystem.LastBootUpTime")


def test_wrapped_tokens():
    header, payload, signature = JWT
    text = f"{header}.{payload}.{signature}"
    rows = [text[i:i + 50] for i in range(0, len(text), 50)]
    prompt = line("PS C:\\lab> git status", y=10 + 20 * len(rows))
    lines = [line(row, y=10 + 20 * i) for i, row in enumerate(rows)] + [prompt]
    assert covered_words(lines) == rows, covered_words(lines)
    # A terminal wraps back to its left edge, not to where the token started.
    lines = [line("Authorization: Bearer " + text[:28])] + [line(text[28:78], y=30), line(text[78:], y=50)]
    assert covered_words(lines) == [text[:28], text[28:78], text[78:]], covered_words(lines)
    # Text under a complete token is not a continuation.
    after = [line(".".join(JWT)), line("aws-hardening-lab-2026 is ready", y=30), line("Done in 3 seconds", y=50)]
    assert covered_words(after) == [".".join(JWT)], covered_words(after)


def test_private_key_block():
    pem = fake_pem(random.Random(4))
    # Lines that do not look random at all are covered too, and what surrounds the block is not.
    pem[3], pem[6] = "A" * 64, "misread as some words"
    text = ["PS C:\\lab> cat key.pem", *pem, "PS C:\\lab> git status", "On branch main"]
    lines = [line(row, y=10 + 20 * i) for i, row in enumerate(text)]
    assert covered_words(lines) == " ".join(pem).split(), covered_words(lines)
    # A line the engine never returned is still inside the block's box.
    without = lines[:5] + lines[6:]
    x, y, w, h = lines[5][0][1]
    assert any(b[0] <= x and b[1] <= y and b[2] >= x + w and b[3] >= y + h for b, _ in rs.detect(without, SIZE))
    # END, or BEGIN, outside the crop.
    assert covered_words(lines[:9]) == " ".join(pem[:8]).split(), covered_words(lines[:9])
    assert covered_words(lines[6:]) == " ".join(pem[5:]).split(), covered_words(lines[6:])
    cut = lines[:5] + [line("Remember to rotate the key", y=110), line("every ninety days", y=130)]
    assert covered_words(cut) == " ".join(pem[:4]).split(), covered_words(cut)
    assert rs.qr_reasons(rs.clean_payload("\n".join(pem))) >= {"private key"}
    for word in ("PUBLIC KEY", "CERTIFICATE"):
        shown = [f"-----BEGIN {word}-----", "abcdefgh", f"-----END {word}-----"]
        assert covered_words([line(row, y=10 + 20 * i) for i, row in enumerate(shown)]) == []
    assert_clean("begin private key rotation in 30 days", "The file holds a PRIVATE KEY you must protect")


def test_card_numbers():
    # Numbers published by payment processors for testing.
    assert_hidden("Card 4242 4242 4242 4242 exp 12/28", ["4242"] * 4)
    assert_hidden("Card 4242 4242 4242 4242 123", ["4242"] * 4)  # not swallowed by the security code
    assert_hidden("Paid with 5555555555554444 today", ["5555555555554444"])
    assert_hidden("2223-0031-2200-3222")
    assert_hidden("3782 822463 10005")
    assert_hidden("6011111111111117")
    assert_hidden("36227206271667")
    assert_hidden("4242 4242 4242 4243")  # one digit misread: the grouping alone is enough
    assert_hidden("4242 4242 4242 424Z", ["4242"] * 3)  # still caught as before, by the account ID rule
    assert "payment card number" in rs.qr_reasons("4242424242424242")
    assert_clean("Order 4500123412341234", "Order number 4111111111111112",  # no Luhn check digit
                 "IMEI 356938035643809", "1732530000000000", "1732530000000000000", "Invoice 9011000990139424",
                 "0.4242424242424242", "Build 4242424242")


def test_label_same_line():
    assert_hidden("Account name theo-security-lab", ["theo-security-lab"])
    assert_hidden("Account name: theo lab", ["theo", "lab"])
    assert_hidden("Session token value-without-pattern", ["value-without-pattern"])
    assert_hidden("Public IPv4 5423928.85", ["5423928.85"])  # OCR dropped the dots
    # The value starts in the label's last word, as OCR reads AWS_SECRET_ACCESS_KEY=... in a terminal font.
    assert_hidden("AWS SECRET ACCESS KEY=X7 9Syl PNm4", ["KEY=X7", "9Syl", "PNm4"])
    assert_hidden("AWS SECRET ACCESS KEY=w\ufffda1rXUtnFEM1/plain", ["KEY=w\ufffda1rXUtnFEM1/plain"])
    assert_hidden("Account ID: value", ["value"])  # nothing after the colon in that word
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
        boxes, seconds, lines, _ = rs.scan(img)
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
    boxes, _, lines, _ = rs.scan(img)
    text = rs.ocr_text(lines, [])
    assert "\u00d8" not in text and "1230" in text, ascii(text)
    assert any(r[0] <= bbox[0] and r[2] >= bbox[2] and "account ID" in reason for r, reason in boxes), boxes


def test_tokens_with_real_ocr():
    # The engine skips many long tokens altogether, so this is as much a test of add_skipped() as of the rules.
    rng, missed, total, over = random.Random(12), [], 0, []
    for theme, font_file, size in ((LIGHT, "segoeui.ttf", 15), (DARK, "consola.ttf", 15), (LIGHT, "CascadiaMono.ttf", 14),
                                   (DARK, "arial.ttf", 14)):
        font = ImageFont.truetype(rf"C:\Windows\Fonts\{font_file}", size)
        tokens = {**fake_tokens(rng), "card": "4242 4242 4242 4242", "bare card": "5555555555554444"}
        rows = [("Settings for the lab", "")] + [("Value ", token) for token in tokens.values()]
        rows += [("", row) for row in fake_pem(rng)] + [("Region us-east-1 updated 2026-11-25", "")]
        img = Image.new("RGB", (1300, 24 * len(rows) + 30), theme[0])
        draw = ImageDraw.Draw(img)
        boxes_of = []
        for i, (label, secret) in enumerate(rows):
            draw.text((20, 14 + 24 * i), label + secret, fill=theme[1], font=font)
            x = 20 + draw.textlength(label, font=font)
            boxes_of.append((label, secret, draw.textbbox((x, 14 + 24 * i), secret, font=font),
                             draw.textbbox((20, 14 + 24 * i), label.strip(), font=font)))
        boxes, seconds, _, warnings = rs.scan(img)
        assert not warnings, warnings
        mask = Image.new("L", img.size, 0)
        for rect, _ in boxes:
            ImageDraw.Draw(mask).rectangle(rect, fill=255)
        for label, secret, value_box, label_box in boxes_of:
            if secret:
                total += 1
                share = mask.crop(tuple(map(int, value_box))).resize((1, 1), Image.BOX).getpixel((0, 0)) / 255
                if share < 0.75:
                    missed.append((font_file, secret[:12], round(share, 2)))
            elif mask.crop(tuple(map(int, label_box))).getbbox():
                over.append((font_file, label))
        print(f"    {font_file} {size}px: {len(boxes)} boxes, scanned in {seconds:.2f} s")
    print(f"    {len(missed)} of {total} not covered: {missed}")
    assert not over, over
    assert len(missed) <= 4, missed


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
            boxes, _, lines, _ = rs.scan(img)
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
    boxes, _, _, _ = rs.scan(img)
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
        boxes, _, lines, _ = rs.scan(img)
        assert boxes == [], boxes
        # Exactly the caption and the link: nothing OCR made up from the squares.
        assert rs.ocr_text(lines, []).splitlines() == ["Scan the code to continue", LINK], lines
        assert readable_codes(rs.render(img, [])) == [LINK]


def test_qr_with_mfa_seed_is_redacted():
    for theme in (LIGHT, DARK):
        img = qr_screen([(MFA_SEED, 20, 50, 4)], theme)
        assert readable_codes(img) == [MFA_SEED]  # control: it can be read before redaction
        boxes, _, lines, _ = rs.scan(img)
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
    boxes, _, lines, _ = rs.scan(img)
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


def damaged_qr_screen(theme=LIGHT):
    """A code with too much of its middle covered for error correction. Returns (image, code box)."""
    img = qr_screen([(MFA_SEED, 20, 50, 4)], theme)
    x, y, w, h = rs.read_qr_codes(img)[0][1]
    ImageDraw.Draw(img).rectangle((x + w * 0.35, y + h * 0.35, x + w * 0.65, y + h * 0.65), fill=(200, 60, 60))
    return img, (x, y, x + w, y + h)


def test_unreadable_qr_is_covered():
    for theme in (LIGHT, DARK):
        img, code = damaged_qr_screen(theme)
        assert readable_codes(img) == []
        boxes, _, lines, warnings = rs.scan(img)
        assert [reason for _, reason in boxes] == [rs.UNREADABLE_REASON], boxes  # one box, though it is reported often
        rect = boxes[0][0]
        assert rect[0] <= code[0] and rect[1] <= code[1] and rect[2] >= code[2] and rect[3] >= code[3], (rect, code)
        assert warnings == [rs.QR_UNREADABLE], warnings
        assert rs.ocr_text(lines, [rect]).splitlines() == ["Scan the code to continue", "[redacted]"]
        assert rs.ocr_text(lines, []).splitlines()[-1] == rs.UNREADABLE
    # Next to a readable code, only the damaged one is covered.
    img, code = damaged_qr_screen()
    img.paste(qr_screen([(LINK, 0, 0, 4)], size=(165, 165)), (400, 50))
    boxes, _, lines, warnings = rs.scan(img)
    assert len(boxes) == 1 and boxes[0][0][2] < 400 and warnings == [rs.QR_UNREADABLE], boxes
    assert LINK in rs.ocr_text(lines, [rect for rect, _ in boxes])


def test_no_unreadable_qr_on_ordinary_screens():
    rng = random.Random(8)
    screens = [console_screen(theme, font, size)[0] for theme in (LIGHT, DARK)
               for font in ("segoeui.ttf", "arial.ttf", "verdana.ttf") for size in (12, 14, 16)]
    for _ in range(20):  # nested squares and checkered icons, which look most like a code's corners
        img = Image.new("RGB", (900, 600), "white")
        draw = ImageDraw.Draw(img)
        for _ in range(60):
            x, y, s = rng.randrange(850), rng.randrange(550), rng.choice((16, 24, 32, 48))
            draw.rectangle((x, y, x + s, y + s), outline="black", width=max(1, s // 8))
            draw.rectangle((x + s // 4, y + s // 4, x + 3 * s // 4, y + 3 * s // 4), fill="black")
        screens.append(img)
    found = [codes for codes in map(rs.read_qr_codes, screens) if codes]
    assert not found, found


def test_ocr_failure_still_reads_qr_codes():
    img, original = damaged_qr_screen()[0], rs._ocr_engine

    def broken():
        raise RuntimeError("no Windows OCR language is installed")
    rs._ocr_engine = broken
    rs.log.disabled = True
    try:
        boxes, _, lines, warnings = rs.scan(img)
    finally:
        rs._ocr_engine = original
        rs.log.disabled = False
    assert len(boxes) == 1 and warnings == [rs.OCR_FAILED, rs.QR_UNREADABLE], (boxes, warnings)  # OCR first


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
        _, _, lines, warnings = rs.scan(img)
    finally:
        zxingcpp.read_barcodes = original
        rs.log.removeHandler(handler)
    assert "Scan the code" in rs.ocr_text(lines, [])  # OCR still ran
    assert records == ["QR decoding failed: RuntimeError"], records
    assert warnings == [rs.QR_FAILED], warnings


# --------------------------------------------------------------------------- capture: keys, geometry, windows
# No real key presses, no real screen: the hook's decision is called directly, and the overlay gets a synthetic
# shot in a window placed off screen.

def test_hook_tells_the_keys_apart():
    events, held, original = queue.Queue(), set(), (rs._pressed, rs.user32)
    listener = rs.KeyListener(events, take_os_keys=False)  # never started, so nothing is registered or hooked
    rs._pressed = held.__contains__
    rs.user32 = SimpleNamespace(keybd_event=lambda *_args: None)
    try:
        for keys, vk, expected in (((), rs.VK_SNAPSHOT, ("trigger",)), ((rs.VK_SHIFT,), rs.VK_SNAPSHOT, ("repeat",)),
                                   ((rs.VK_LWIN,), rs.VK_SNAPSHOT, ("trigger",)),
                                   ((rs.VK_LWIN, rs.VK_SHIFT), ord("S"), ("trigger",)),
                                   ((rs.VK_SHIFT,), ord("S"), None), ((rs.VK_SHIFT,), ord("R"), None)):
            held.clear()
            held.update(keys)
            swallowed = listener._swallow(vk, True)
            assert swallowed == (expected is not None), (keys, vk)
            listener._swallow(vk, True)  # auto-repeat adds no second event
            got = [events.get_nowait() for _ in range(events.qsize())]
            assert got == ([expected] if expected else []), (keys, vk, got)
            assert listener._swallow(vk, False) == swallowed  # its key-up is swallowed too
    finally:
        rs._pressed, rs.user32 = original


def test_capture_geometry():
    assert rs.shift_box((-1900, 10, -1000, 500), 1920, 0) == (20, 10, 920, 500)  # a monitor left of the primary
    assert rs.clamp_box((-8, -8, 400, 300), (300, 200)) == (0, 0, 300, 200)
    assert rs.clamp_box((290, 10, 400, 100), (300, 200)) == (290, 10, 300, 100)
    assert rs.clamp_box((300, 10, 400, 100), (300, 200)) is None and rs.clamp_box((1, 1, 200, 4), (300, 200)) is None
    windows = [(50, 50, 100, 100), (0, 0, 200, 200)]  # topmost first
    assert rs.box_at(windows, 60, 60) == windows[0] and rs.box_at(windows, 100, 60) == windows[1]
    assert rs.box_at(windows, 250, 60) is None and rs.box_at([], 1, 1) is None


def test_list_windows():
    boxes = rs.list_windows()  # bounds only; no titles and no pixels
    assert all(len(b) == 4 and b[2] >= b[0] and b[3] >= b[1] for b in boxes), boxes
    primary = rs.monitor_rect((0, 0, 1, 1))
    assert primary[:2] == (0, 0) and primary[2] > 0, primary
    far = (10 ** 6, 10 ** 6, 10 ** 6 + 10, 10 ** 6 + 10)
    assert rs.monitor_rect(far, rs.MONITOR_DEFAULTTONULL) is None and rs.monitor_rect(far)


def test_overlay():
    shot = Image.new("RGB", (400, 300), "white")
    draw = ImageDraw.Draw(shot)
    draw.rectangle((40, 40, 139, 119), fill="red")
    draw.rectangle((100, 80, 299, 249), fill="blue")
    windows, last = [(40, 40, 140, 120), (100, 80, 300, 250)], (10, 200, 60, 260)
    root, original = tk.Tk(), (rs.monitor_rect, rs.bring_to_front)
    root.withdraw()
    origin = (-3000, -3000)  # off every screen
    rs.monitor_rect = lambda box, *_: (-3000, -3000, -2800, -2700)  # the left half of the shot
    rs.bring_to_front = lambda _win: None  # do not take the keyboard from whoever is running this
    results = []

    def overlay(last=None):
        view = rs.CaptureOverlay(root, shot, origin, windows, last, lambda crop, box: results.append((crop, box)))
        root.update()
        return view

    def check(box, colors=None):
        assert len(results) == 1, results
        crop, got = results.pop()
        assert got == box and (crop is None if box is None else crop.tobytes() == shot.crop(box).tobytes()), got
    try:
        view = overlay()
        view.canvas.event_generate("<Motion>", x=120, y=100)
        assert view.canvas.coords(view.rect) == [40, 40, 140, 120]  # both windows are here; the upper one wins
        view.canvas.event_generate("<Motion>", x=250, y=200)
        assert view.canvas.coords(view.rect) == [100, 80, 300, 250]
        view.canvas.event_generate("<Motion>", x=390, y=10)
        assert view.canvas.itemcget(view.rect, "state") == "hidden"
        view.canvas.event_generate("<ButtonPress-1>", x=250, y=200)
        view.canvas.event_generate("<B1-Motion>", x=252, y=201)  # a shaky click is a click
        view.canvas.event_generate("<ButtonRelease-1>", x=252, y=201)
        check((100, 80, 300, 250))
        assert view.shot is None and view.photo is None  # the full grab is let go
        for release, expected in (((300, 200), (20, 30, 300, 200)), ((900, 200), (20, 30, 400, 200)), ((300, 31), None)):
            view = overlay()
            view.canvas.event_generate("<ButtonPress-1>", x=20, y=30)
            view.canvas.event_generate("<B1-Motion>", x=release[0], y=release[1])
            view.canvas.event_generate("<ButtonRelease-1>", x=release[0], y=release[1])
            check(expected)
        view = overlay()
        view.canvas.event_generate("<ButtonPress-1>", x=390, y=10)
        view.canvas.event_generate("<ButtonRelease-1>", x=390, y=10)
        check(None)  # no window there
        for key, box in (("f", (0, 0, 200, 300)), ("F", (0, 0, 200, 300)), ("r", last), ("R", last), ("Escape", None)):
            view = overlay(last)
            view.key(SimpleNamespace(keysym=key, x=5, y=5))
            check(box)
        view = overlay(last)
        view.canvas.event_generate("<ButtonPress-3>", x=5, y=5)
        check(None)
        view = overlay()
        assert view.win.bind("<KeyPress>")
        view.key(SimpleNamespace(keysym="r", x=5, y=5))  # nothing captured yet, so there is nothing to repeat
        assert results == [] and view.win.winfo_exists()
        view.finish(None)
        results.clear()
    finally:
        rs.monitor_rect, rs.bring_to_front = original
        root.update()  # let Tk finish its own idle work, or it complains on the console
        root.destroy()


def test_repeat_last_region():
    root = tk.Tk()
    root.withdraw()
    opened, reviewed = [], []
    names = ("ImageGrab", "CaptureOverlay", "monitor_rect", "list_windows", "user32", "load_settings")
    original = {name: getattr(rs, name) for name in names}
    shot = Image.new("RGB", (400, 300), "white")
    screen = {"origin": (-400, 0), "on": True}
    rs.ImageGrab = SimpleNamespace(grab=lambda all_screens: shot)
    rs.CaptureOverlay = lambda *args: opened.append(args)
    rs.monitor_rect = lambda box, *_: box if screen["on"] else None
    rs.list_windows = lambda: [(-400, 0, -200, 100), (5000, 0, 5100, 100)]
    rs.user32 = SimpleNamespace(GetSystemMetrics=lambda i: screen["origin"][i - rs.SM_XVIRTUALSCREEN])
    rs.load_settings = dict
    try:
        app = rs.App(root, queue.Queue(), SimpleNamespace(rehook=lambda: None))
        app.root = SimpleNamespace(after=lambda *_args: None)  # poll() is called by hand below
        select = app.region_selected

        def region_selected(crop, box):  # stop before the review window opens
            if crop:
                reviewed.append((crop.size, box))
                app.last = rs.shift_box(box, *app.origin)
            app.done()
        app.region_selected = region_selected

        def event(kind):
            app.events.put((kind,))
            app.poll()
        event("repeat")  # nothing yet: the ordinary overlay opens
        assert len(opened) == 1 and not reviewed and app.busy
        event("repeat")
        assert len(opened) == 1  # ignored while a capture is open
        assert opened[0][3:5] == ([(0, 0, 200, 100)], None), opened[0]  # windows in shot pixels, off-screen one gone
        app.region_selected(shot.crop((50, 60, 150, 160)), (50, 60, 150, 160))
        assert app.last == (-350, 60, -250, 160)
        event("repeat")
        assert len(opened) == 1 and reviewed[-1] == ((100, 100), (50, 60, 150, 160)), reviewed
        screen["origin"] = (-300, 0)  # part of the region is no longer on screen
        event("repeat")
        assert reviewed[-1] == ((50, 100), (0, 60, 50, 160)), reviewed
        screen["on"] = False  # its monitor is gone
        event("repeat")
        assert len(opened) == 2 and opened[1][4] is None and len(reviewed) == 3
        select(None, None)
        assert not app.busy
    finally:
        for name, value in original.items():
            setattr(rs, name, value)
        root.update()  # let Tk finish its own idle work, or it complains on the console
        root.destroy()


def test_review_banner():
    root, original = tk.Tk(), rs.bring_to_front
    root.withdraw()
    rs.bring_to_front = lambda _win: None
    try:
        for warnings in ([], [rs.QR_UNREADABLE], [rs.OCR_FAILED, rs.QR_FAILED]):
            review = rs.ReviewWindow(root, Image.new("RGB", (300, 200), "white"), {}, lambda: None)
            review.win.withdraw()
            review.scan_done([((10, 10, 60, 60), rs.UNREADABLE_REASON)], 0.1, [], warnings)
            assert review.banner.winfo_manager() == ("pack" if warnings else "")
            assert review.banner.cget("text") == "\n".join(warnings)
            assert review.boxes[0].on and review.ready
            review._boxes_at = lambda *_: review.boxes  # click it: it turns off like any other box
            review.press(SimpleNamespace(x=20, y=20))
            review.release(SimpleNamespace(x=20, y=20))
            assert not review.boxes[0].on
            review.close()
    finally:
        rs.bring_to_front = original
        root.update()  # let Tk finish its own idle work, or it complains on the console
        root.destroy()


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
