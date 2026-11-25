"""Tests for RedactShot. Run with:  python test_redactshot.py

The detection tests feed hand-built OCR lines to detect(). The end-to-end tests render fake
AWS console screens with PIL, run the real Windows OCR, and check that every fake secret is
fully covered and unreadable after export. All values here are fake or AWS documentation examples.
"""
import re
import struct
import sys
import tempfile
import time
import traceback
from pathlib import Path

import win32clipboard
from PIL import Image, ImageDraw, ImageFont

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


def test_ocr_scales():
    assert rs.ocr_scales((1920, 1080), 10000) == [2.0, 3.0, 3.5]
    assert rs.ocr_scales((4000, 1000), 10000) == [2.0, 2.5]
    assert rs.ocr_scales((12000, 1000), 10000) == [10000 / 12000]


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
    lines = [ln for scale in (1.0, *rs.OCR_SCALES) for ln in rs.ocr_lines(img, scale)]
    return lines, " ".join(rs._norm(" ".join(t for t, _ in ln)) + "|" for ln in lines)


def test_end_to_end_with_real_ocr():
    variants = [(LIGHT, "segoeui.ttf", 14), (DARK, "segoeui.ttf", 13),
                (LIGHT, "arial.ttf", 15), (DARK, "arial.ttf", 16)]
    for theme, font_file, size in variants:
        name = f"{'light' if theme is LIGHT else 'dark'} {font_file} {size}px"
        img, secrets, harmless = console_screen(theme, font_file, size)
        boxes, timings = rs.scan(img)
        print(f"    {name}: {len(boxes)} boxes, OCR+detect "
              + ", ".join(f"{s:g}x {t * 1000:.0f} ms" for s, t in timings))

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
