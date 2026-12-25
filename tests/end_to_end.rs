//! Rendered test screens, the real Windows OCR, QR codes and the two ways out. All values are fake or
//! AWS documentation examples.
mod common;
#[path = "common/draw.rs"]
mod draw;

use common::{fake_pem, fake_tokens};
use draw::{Font, font, outline, text, text_width};
use redactshot::detect::{PAD, UNREADABLE, UNREADABLE_REASON, fix_digits, norm, ocr_text};
use redactshot::export::{self, Fill, match_color, render};
use redactshot::image::{Filter, Image};
use redactshot::scan::{OCR_FAILED, QR_FAILED, QR_UNREADABLE, Scan, scan, scan_with};
use redactshot::{Found, Line, PxBox, config, ocr, qr};
use std::path::{Path, PathBuf};
use zxingcpp::{BarcodeCreator, BarcodeFormat, BarcodeReader, BarcodeWriter, ImageFormat, ImageView};

const WHITE: [u8; 3] = [255; 3];
const BLACK: [u8; 3] = [0; 3];

struct Theme {
    page: [u8; 3],
    ink: [u8; 3],
    accent: [u8; 3],
}
const LIGHT: Theme = Theme { page: WHITE, ink: [16, 24, 32], accent: [0, 115, 187] };
const DARK: Theme = Theme { page: [15, 20, 26], ink: [230, 233, 236], accent: [66, 184, 255] };

fn rects(boxes: &[Found]) -> Vec<PxBox> {
    boxes.iter().map(|found| found.0).collect()
}

/// White where a box covers the image, black elsewhere.
fn mask(img: &Image, boxes: &[Found]) -> Image {
    render(&Image::new(img.w, img.h, BLACK), &rects(boxes), Fill::Color(WHITE))
}

fn fully_covered(mask: &Image, rect: PxBox) -> bool {
    mask.crop(rect).data.iter().all(|&v| v == 255)
}

fn shown(scan: &Scan) -> String {
    ocr_text(&scan.lines, &rects(&scan.boxes))
}

/// A folder of its own for one test, removed afterwards.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("redactshot-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------- images

#[test]
fn render_is_solid_and_leaves_the_crop_alone() {
    let crop = Image::new(50, 20, WHITE);
    let out = render(&crop, &[(5, 5, 9, 9)], Fill::Color(BLACK));
    assert_eq!((out.pixel(5, 5), out.pixel(9, 9), out.pixel(10, 10)), (BLACK, BLACK, WHITE));
    assert_eq!(crop, Image::new(50, 20, WHITE));
}

#[test]
fn fill_colors() {
    for page in [WHITE, [15, 27, 42]] {
        let mut img = Image::new(200, 40, page);
        text(&mut img, 20, 12, "AKIAIOSFODNN7EXAMPLE", font("Segoe UI", 12), [200, 30, 30]);
        let area = (14, 8, 185, 30);
        let blue = [0x12, 0x34, 0x56];
        for (fill, expected) in [(Fill::Match, page), (Fill::Color(blue), blue), (Fill::Color(BLACK), BLACK)] {
            let out = render(&img, &[area], fill).crop((area.0, area.1, area.2 + 1, area.3 + 1));
            assert!(out.data.chunks_exact(3).all(|p| p == expected), "one flat colour, text gone");
        }
    }
    assert_eq!(match_color(&Image::new(4, 4, [9; 3]), (0, 0, 3, 3)), BLACK, "no ring to sample");
}

#[test]
fn crop_and_paste_at_the_edges() {
    let img = Image::new(10, 10, WHITE);
    let crop = img.crop((-2, -2, 5, 5));
    assert_eq!((crop.size(), crop.pixel(0, 0), crop.pixel(2, 2)), ((7, 7), BLACK, WHITE));
    let mut target = Image::new(10, 10, BLACK);
    target.paste(&img, 6, -3);
    assert_eq!((target.pixel(9, 0), target.pixel(6, 6), target.pixel(5, 0), target.pixel(6, 7)), (WHITE, WHITE, BLACK, BLACK));
    assert_eq!(img.resize(20, 5, Filter::Lanczos), Image::new(20, 5, WHITE));
}

// ---------------------------------------------------------------- end to end with the real OCR

/// A fake AWS security-credentials page: the image, every secret with its box, and harmless words.
fn console_screen(theme: &Theme, face: &'static str, px: i32) -> (Image, Vec<(&'static str, PxBox)>) {
    let mut img = Image::new(980, 420, theme.page);
    let plain = font(face, px);
    let bold = Font { bold: true, px: px + 2, ..plain };
    text(&mut img, 20, 14, "My security credentials (root user)", bold, theme.ink);
    outline(&mut img, (690, 10, 860, 38), 2, theme.accent);
    for (x, y, label) in [(708, 15, "Create access key"), (20, 380, "Delete"), (120, 380, "Deactivate")] {
        text(&mut img, x, y, label, plain, theme.accent);
    }
    for (x, y, label) in [
        (20, 60, "Access key ID"), (320, 60, "Created"), (480, 60, "Status"), (320, 84, "2026-11-25"),
        (480, 84, "Active"), (20, 130, "Secret access key"), (480, 200, "Region us-east-1"), (20, 236, "ARN"),
        (480, 340, "VPC CIDR 10.0.0.0/16"),
    ] {
        text(&mut img, x, y, label, plain, theme.ink);
    }
    let secrets = [
        (84, "", "AKIAIOSFODNN7EXAMPLE"),
        (154, "", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        (200, "Account ID ", "1234-5678-9012"),
        (258, "", "arn:aws:iam::123456789012:root"),
        (304, "Root user email ", "root@example.com"),
        (340, "Public IPv4 ", "54.239.28.85"),
    ]
    .map(|(y, label, value)| {
        text(&mut img, 20, y, label, plain, theme.ink);
        (value, text(&mut img, 20 + text_width(label, plain), y, value, plain, theme.ink))
    });
    (img, secrets.to_vec())
}

const HARMLESS: [&str; 12] = [
    "security", "credentials", "create", "created", "status", "active", "secret", "region", "delete",
    "deactivate", "2026-11-25", "10.0.0.0/16",
];

/// Normalised fragments of each fake secret, chosen to avoid letters OCR confuses (I/l), so the check
/// cannot pass just because OCR misspelled a value.
const FORBIDDEN: [&str; 8] =
    ["osfodnn7", "k7mdeng", "bpxrfi", "examplekey", "123456789012", "root@example", "54.239.28.85", "arnaws"];

/// Everything OCR can read in an image, at 1x and every scan scale.
fn readable_text(img: &Image) -> Vec<Line> {
    let scales = std::iter::once(1.0).chain(ocr::PASSES.map(|pass| pass.0));
    scales.flat_map(|scale| ocr::recognize(img, scale, Filter::Lanczos).unwrap()).collect()
}

fn normalised(lines: &[Line]) -> String {
    lines.iter().map(|line| norm(&ocr_text(std::slice::from_ref(line), &[])) + "|").collect()
}

#[test]
fn end_to_end_with_real_ocr() {
    // Sizes at which the engine can read every value in GDI's text, or the control below would fail. At some
    // others it cannot read "arn:aws:iam::", so only the account ID behind it is covered.
    for (name, theme, face, px) in [
        ("light", LIGHT, "Segoe UI", 15), ("dark", DARK, "Segoe UI", 14), ("light", LIGHT, "Arial", 14),
        ("dark", DARK, "Arial", 18),
    ] {
        let name = format!("{name} {face} {px}px");
        let (img, secrets) = console_screen(&theme, face, px);
        let result = scan(&img, &[]);
        let view = shown(&result);
        for secret in FORBIDDEN {
            assert!(!norm(&view).contains(secret), "{name}: the Text view shows {secret}");
        }
        assert!(view.contains("[redacted]") && view.contains("credentials"), "{view}");
        println!("{name}: {} boxes, scanned in {:.2} s", result.boxes.len(), result.seconds);

        let mask = mask(&img, &result.boxes);
        for (value, area) in secrets {
            assert!(fully_covered(&mask, area), "{name}: {value} not fully covered");
        }
        // Control: OCR can read every fragment before redaction, so its absence afterwards means something.
        let before = normalised(&readable_text(&img));
        for secret in FORBIDDEN {
            assert!(before.contains(secret), "{name}: control failed, OCR cannot read {secret} before redaction");
        }
        let lines = readable_text(&render(&img, &rects(&result.boxes), Fill::Color(BLACK)));
        let after = normalised(&lines);
        for secret in FORBIDDEN {
            assert!(!after.contains(secret), "{name}: {secret} still readable after export");
        }
        for line in &lines {
            let digits = fix_digits(&ocr_text(std::slice::from_ref(line), &[])).replace(['-', ' '], "");
            let longest = digits.split(|c: char| !c.is_ascii_digit()).map(str::len).max();
            assert!(longest < Some(12), "{name}: a 12-digit run is readable");
        }
        let missing: Vec<_> = HARMLESS.iter().filter(|word| !after.contains(&norm(word))).collect();
        assert!(missing.len() <= 1, "{name}: harmless text over-redacted: {missing:?}");
    }
}

#[test]
fn slashed_zero_is_read_as_zero() {
    // OCR returns a slashed zero as the letter O-slash; with no label nearby, only the account-ID rule can
    // catch this, and it needs real digits.
    let (mut img, segoe) = (Image::new(520, 40, WHITE), font("Segoe UI", 15));
    text(&mut img, 10, 10, "Billing ", segoe, BLACK);
    let value = "123\u{d8}-456\u{d8}-789\u{d8}";
    let area = text(&mut img, 10 + text_width("Billing ", segoe), 10, value, segoe, BLACK);
    let result = scan(&img, &[]);
    let read = ocr_text(&result.lines, &[]);
    assert!(!read.contains('\u{d8}') && read.contains("1230"), "{read}");
    assert!(
        result.boxes.iter().any(|(r, why)| r.0 <= area.0 && r.2 >= area.2 - 1 && why.contains("account ID")),
        "{:?}",
        result.boxes
    );
}

#[test]
fn tokens_with_real_ocr() {
    // The engine skips many long tokens altogether, so this tests reading them again as much as the rules.
    let mut rng = common::Rng::new(12);
    let (mut missed, mut total) = (Vec::new(), 0);
    for (theme, face, px) in
        [(LIGHT, "Segoe UI", 15), (DARK, "Consolas", 15), (LIGHT, "Cascadia Mono", 14), (DARK, "Arial", 14)]
    {
        let mut rows = vec![("Settings for the lab", String::new())];
        rows.extend(fake_tokens(&mut rng).into_iter().map(|(_, token)| ("Value ", token)));
        rows.push(("Value ", "4242 4242 4242 4242".to_owned()));
        rows.push(("Value ", "5555555555554444".to_owned()));
        rows.extend(fake_pem(&mut rng, 10).into_iter().map(|row| ("", row)));
        rows.push(("Region us-east-1 updated 2026-11-25", String::new()));
        let (mut img, plain) = (Image::new(1300, 24 * rows.len() as i32 + 30, theme.page), font(face, px));
        let mut areas = Vec::new();
        for (i, (label, secret)) in rows.iter().enumerate() {
            let y = 14 + 24 * i as i32;
            let label_area = text(&mut img, 20, y, label, plain, theme.ink);
            areas.push((label_area, text(&mut img, 20 + text_width(label, plain), y, secret, plain, theme.ink)));
        }
        let result = scan(&img, &[]);
        assert!(result.warnings.is_empty(), "{:?}", result.warnings);
        let mask = mask(&img, &result.boxes);
        for ((label, secret), (label_area, secret_area)) in rows.iter().zip(areas) {
            if secret.is_empty() {
                assert!(mask.crop(label_area).data.iter().all(|&v| v == 0), "{face}: {label} was covered");
                continue;
            }
            total += 1;
            let part = mask.crop(secret_area).data;
            let share = part.iter().filter(|&&v| v == 255).count() as f64 / part.len() as f64;
            if share < 0.75 {
                missed.push((face, secret.chars().take(12).collect::<String>(), share));
            }
        }
        println!("{face} {px}px: {} boxes, scanned in {:.2} s", result.boxes.len(), result.seconds);
    }
    println!("{} of {total} not covered: {missed:?}", missed.len());
    // The Python version misses the same five in these images.
    assert!(missed.len() <= 5, "{missed:?}");
}

#[test]
fn tight_single_line_crops() {
    // The engine read nothing, or fragments, in crops a line high, so the value stayed visible.
    for value in ["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "1234-5678-9012", "AKIAIOSFODNN7EXAMPLE"] {
        for (px, edge) in [(12, 0), (14, 2), (16, 5)] {
            let mut page = Image::new(700, 200, WHITE);
            let ink = text(&mut page, 20, 90, value, font("Segoe UI", px), BLACK);
            let img = page.crop((ink.0 - edge, ink.1 - edge, ink.2 + edge, ink.3 + edge));
            let result = scan(&img, &[]);
            assert!(
                result.boxes.iter().any(|&(r, _)| {
                    r.0 <= edge && r.1 <= edge && r.2 >= img.w - 1 - edge && r.3 >= img.h - 1 - edge
                }),
                "{value} {px}px +{edge}: {:?} {:?}",
                result.boxes,
                result.lines
            );
        }
    }
}

#[test]
fn a_box_grows_to_the_end_of_the_word() {
    let mut img = Image::new(1000, 40, WHITE);
    for x in (20..200).step_by(4).chain((210..300).step_by(4)) {
        img.fill((x, 12, x, 24), BLACK); // two "words" of strokes with a 10-pixel gap
    }
    let grey = img.grey();
    assert_eq!(ocr::cover_word(&grey, (17, 9, 60, 27)), (17, 9, 196 + PAD, 27));
    assert_eq!(ocr::cover_word(&grey, (207, 9, 301, 27)), (207, 9, 301, 27), "already whole");
    img.fill((0, 18, 999, 18), BLACK); // a ruled line has no gap to stop at, so nothing is widened
    assert_eq!(ocr::cover_word(&img.grey(), (500, 9, 560, 27)), (500, 9, 560, 27));
}

#[test]
fn a_value_the_engine_stops_reading_is_covered() {
    // The engine often returns only "arn:aws:iam." for rows like these.
    let (mut img, segoe) = (Image::new(900, 420, WHITE), font("Segoe UI", 13));
    let areas: Vec<PxBox> = (0..12)
        .map(|i| {
            let y = 20 + (24.7 * f64::from(i)) as i32;
            text(&mut img, 20, y, "deploy-bot", segoe, BLACK);
            let value = format!("arn:aws:iam::{}:role/Admin", 111_122_223_333_i64 + 11111 * i64::from(i));
            text(&mut img, 300, y, &value, segoe, BLACK)
        })
        .collect();
    let mask = mask(&img, &scan(&img, &[]).boxes);
    let missed: Vec<_> = areas.into_iter().filter(|&area| !fully_covered(&mask, area)).collect();
    assert!(missed.is_empty(), "{missed:?}");
}

#[test]
fn ocr_passes_are_capped() {
    let scales = |size| ocr::passes(size, 10000).into_iter().map(|pass| pass.0).collect::<Vec<_>>();
    assert_eq!(scales((1920, 1080)), [1.5, 2.0, 3.0, 3.5]);
    assert_eq!(scales((4000, 1000)), [1.5, 2.0, 2.5, 2.5], "capped, but still two different filters");
    assert_eq!(scales((12000, 1000)), [10000.0 / 12000.0; 2]);
}

// ---------------------------------------------------------------- QR codes

const CAPTION: &str = "Scan the code to continue";
const LINK: &str = "https://example.com/docs/start?utm_source=poster&page=2";
const MFA_SEED: &str = "otpauth://totp/Example:root?secret=JBSWY3DPEHPK3PXP&issuer=Example";

/// A QR code in the theme's colours.
fn qr_image(payload: &[u8], scale: i32, theme: &Theme) -> Image {
    let code = BarcodeCreator::new(BarcodeFormat::QRCode);
    let code = match std::str::from_utf8(payload) {
        Ok(text) if !text.contains('\0') => code.from_str(text).unwrap(),
        _ => code.from_slice(payload).unwrap(),
    };
    let code = code.to_image_with(&BarcodeWriter::new().scale(scale)).unwrap();
    let data = code.data().iter().flat_map(|&v| if v < 128 { theme.ink } else { theme.page }).collect();
    Image { w: code.width(), h: code.height(), data }
}

/// Codes given as (payload, x, y, pixels per square) under a line of ordinary page text.
fn qr_screen(codes: &[(&str, i32, i32, i32)], theme: &Theme) -> Image {
    let mut img = Image::new(760, 330, theme.page);
    text(&mut img, 20, 12, CAPTION, font("Segoe UI", 15), theme.ink);
    for &(payload, x, y, scale) in codes {
        img.paste(&qr_image(payload.as_bytes(), scale, theme), x, y);
    }
    img
}

fn readable_codes(img: &Image) -> Vec<String> {
    let view = ImageView::from_slice(&img.data, img.w, img.h, ImageFormat::RGB).unwrap();
    let mut codes: Vec<String> = BarcodeReader::new()
        .formats(BarcodeFormat::QRCode)
        .from(view)
        .unwrap()
        .iter()
        .map(|code| code.text())
        .collect();
    codes.sort();
    codes
}

#[test]
fn qr_link_in_text() {
    for (theme, scale) in [(LIGHT, 4), (DARK, 4), (LIGHT, 2), (DARK, 2)] {
        let img = qr_screen(&[(LINK, 20, 50, scale)], &theme);
        let result = scan(&img, &[]);
        assert_eq!(result.boxes, []);
        // Exactly the caption and the link: nothing OCR made up from the squares.
        assert_eq!(ocr_text(&result.lines, &[]), format!("{CAPTION}\n{LINK}"));
        assert_eq!(readable_codes(&render(&img, &[], Fill::Color(BLACK))), [LINK]);
    }
}

#[test]
fn qr_with_mfa_seed_is_redacted() {
    for theme in [LIGHT, DARK] {
        let img = qr_screen(&[(MFA_SEED, 20, 50, 4)], &theme);
        assert_eq!(readable_codes(&img), [MFA_SEED], "control: it can be read before redaction");
        let result = scan(&img, &[]);
        assert!(result.boxes.len() == 1 && result.boxes[0].1.contains("MFA seed in QR code"), "{:?}", result.boxes);
        let exported = render(&img, &rects(&result.boxes), Fill::Color(BLACK));
        assert!(readable_codes(&exported).is_empty());
        let code = &result.lines.last().unwrap()[0];
        let area = (code.x as i32, code.y as i32, (code.x + code.w) as i32, (code.y + code.h) as i32);
        assert!(exported.crop(area).data.iter().all(|&v| v == 0), "no square left at all");
        assert_eq!(shown(&result), format!("{CAPTION}\n[redacted]"));
        assert!(ocr_text(&result.lines, &[]).contains(MFA_SEED), "box turned off: the text follows");
    }
}

#[test]
fn several_qr_codes_and_none() {
    let other = "https://example.org/b";
    let img = qr_screen(&[(LINK, 20, 50, 3), (MFA_SEED, 250, 50, 3), (other, 520, 50, 4)], &LIGHT);
    let result = scan(&img, &[]);
    let view = shown(&result);
    let mut last: Vec<&str> = view.lines().rev().take(3).collect();
    last.sort();
    assert_eq!((result.boxes.len(), last), (1, vec!["[redacted]", LINK, other]));
    assert_eq!(readable_codes(&render(&img, &rects(&result.boxes), Fill::Color(BLACK))), [LINK, other]);
    let empty = qr_screen(&[], &LIGHT);
    assert_eq!(qr::read_codes(&empty, &empty.grey()).unwrap(), []);
}

#[test]
fn a_nul_in_a_qr_payload_hides_nothing() {
    // The C interface of the decoder ends its text at a NUL character.
    let mut img = Image::new(400, 400, WHITE);
    img.paste(&qr_image(b"Table 12\0AKIAIOSFODNN7EXAMPLE", 4, &LIGHT), 20, 20);
    let codes = qr::read_codes(&img, &img.grey()).unwrap();
    assert!(codes.len() == 1 && codes[0].text.contains("AKIAIOSFODNN7EXAMPLE"), "{codes:?}");
    assert_eq!(scan(&img, &[]).boxes.len(), 1);
}

/// A code with too much of its middle covered for error correction, and where it is.
fn damaged_qr_screen(theme: &Theme) -> (Image, PxBox) {
    let mut img = qr_screen(&[(MFA_SEED, 20, 50, 4)], theme);
    let code = qr::read_codes(&img, &img.grey()).unwrap().remove(0);
    let at = |share: f64| ((code.x + code.w * share) as i32, (code.y + code.h * share) as i32);
    let ((x0, y0), (x1, y1)) = (at(0.35), at(0.65));
    img.fill((x0, y0, x1, y1), [200, 60, 60]);
    let ((left, top), (right, bottom)) = (at(0.0), at(1.0));
    (img, (left, top, right, bottom))
}

#[test]
fn unreadable_qr_is_covered() {
    for theme in [LIGHT, DARK] {
        let (img, code) = damaged_qr_screen(&theme);
        assert!(readable_codes(&img).is_empty());
        let result = scan(&img, &[]);
        assert_eq!(result.boxes.len(), 1, "one box, though the decoder reports it often: {:?}", result.boxes);
        let (rect, reason) = &result.boxes[0];
        assert_eq!(reason, UNREADABLE_REASON);
        assert!(rect.0 <= code.0 && rect.1 <= code.1 && rect.2 >= code.2 && rect.3 >= code.3);
        assert_eq!(result.warnings, [QR_UNREADABLE]);
        assert_eq!(shown(&result), format!("{CAPTION}\n[redacted]"));
        assert_eq!(ocr_text(&result.lines, &[]).lines().last(), Some(UNREADABLE));
    }
    // Next to a readable code, only the damaged one is covered.
    let (mut img, _) = damaged_qr_screen(&LIGHT);
    img.paste(&qr_image(LINK.as_bytes(), 4, &LIGHT), 400, 50);
    let result = scan(&img, &[]);
    assert!(result.boxes.len() == 1 && result.boxes[0].0.2 < 400, "{:?}", result.boxes);
    assert_eq!(result.warnings, [QR_UNREADABLE]);
    assert!(shown(&result).contains(LINK));
}

#[test]
fn no_unreadable_qr_on_ordinary_screens() {
    let mut screens = Vec::new();
    for theme in [LIGHT, DARK] {
        for face in ["Segoe UI", "Arial", "Verdana"] {
            screens.extend([12, 14, 16].map(|px| console_screen(&theme, face, px).0));
        }
    }
    let mut rng = common::Rng::new(8);
    for _ in 0..20 {
        // Nested squares and checkered icons, which look most like a code's corners.
        let mut img = Image::new(900, 600, WHITE);
        for _ in 0..60 {
            let (x, y) = (rng.below(850) as i32, rng.below(550) as i32);
            let s = [16, 24, 32, 48][rng.below(4)];
            outline(&mut img, (x, y, x + s, y + s), (s / 8).max(1), BLACK);
            img.fill((x + s / 4, y + s / 4, x + 3 * s / 4, y + 3 * s / 4), BLACK);
        }
        screens.push(img);
    }
    for img in screens {
        assert_eq!(qr::read_codes(&img, &img.grey()).unwrap(), []);
    }
}

// ---------------------------------------------------------------- failures, files and the clipboard

/// Send the settings folder somewhere harmless, once, before anything writes to it.
fn use_temp_app_dir() -> &'static Path {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("redactshot-test-{}-appdata", std::process::id()));
        // SAFETY: only this process reads it, and every test that depends on it comes through here first.
        unsafe { std::env::set_var("APPDATA", &dir) };
        dir
    })
}

#[test]
fn ocr_failure_still_reads_qr_codes() {
    use_temp_app_dir();
    let (img, _) = damaged_qr_screen(&LIGHT);
    let result = scan_with(&img, &[], |_, _| Err("no Windows OCR language is installed".into()), qr::read_codes);
    assert_eq!(result.boxes.len(), 1);
    assert_eq!(result.warnings, [OCR_FAILED, QR_UNREADABLE], "OCR first");
}

#[test]
fn qr_failure_is_logged_without_content() {
    use_temp_app_dir();
    let img = qr_screen(&[(LINK, 20, 50, 4)], &LIGHT);
    let result = scan_with(&img, &[], |img, grey| Ok(ocr::read_text(img, grey)?), |_, _| Err(LINK.into()));
    assert!(ocr_text(&result.lines, &[]).contains("Scan the code"), "OCR still ran");
    assert_eq!(result.warnings, [QR_FAILED]);
    let log = std::fs::read_to_string(config::error_log()).unwrap();
    assert!(log.contains("QR decoding failed") && !log.contains("example.com"), "{log}");
}

#[test]
fn terms_file_template() {
    let folder = TempDir::new("terms");
    let path = folder.0.join("RedactShot").join("terms.txt");
    assert!(config::load_terms(&path).unwrap().is_empty());
    assert!(std::fs::read_to_string(&path).unwrap().contains("Never put secret access keys"));
    std::fs::write(&path, "# comment\r\n111122223333\r\n\r\n  root@example.com  \r\n").unwrap();
    assert_eq!(config::load_terms(&path).unwrap(), ["111122223333", "root@example.com"]);
    std::fs::write(&path, b"\xef\xbb\xbf# comment\nlab\ncaf\xe9\n").unwrap(); // Notepad's BOM, and a stray byte
    assert_eq!(config::load_terms(&path).unwrap(), ["lab", "caf\u{fffd}"]);
}

fn png_chunks(path: &Path) -> Vec<String> {
    let data = std::fs::read(path).unwrap();
    assert_eq!(&data[..8], b"\x89PNG\r\n\x1a\n");
    let (mut chunks, mut at) = (Vec::new(), 8);
    while at < data.len() {
        chunks.push(String::from_utf8_lossy(&data[at + 4..at + 8]).into_owned());
        at += 12 + u32::from_be_bytes(data[at..at + 4].try_into().unwrap()) as usize;
    }
    chunks
}

#[test]
fn saved_png_has_no_metadata() {
    let folder = TempDir::new("png");
    let (img, _) = console_screen(&LIGHT, "Segoe UI", 14);
    let first = export::save_png(&render(&img, &[(0, 0, 10, 10)], Fill::Color(BLACK)), &folder.0).unwrap();
    let second = export::save_png(&img, &folder.0).unwrap();
    assert_ne!(first, second, "two saves in the same second");
    let name = second.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("redactshot_20") && name.ends_with(".png"), "{name}");
    let mut chunks = png_chunks(&first);
    chunks.dedup();
    assert_eq!(chunks, ["IHDR", "IDAT", "IEND"]);
    let mut reader = png::Decoder::new(std::io::BufReader::new(std::fs::File::open(&second).unwrap())).read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut pixels).unwrap();
    assert!(pixels == img.data, "the file holds exactly the pixels that were saved");
}

#[test]
fn clipboard_round_trip() {
    use windows::Win32::System::Ole::{CF_DIB, CF_UNICODETEXT};
    let saved = clipboard::read(CF_UNICODETEXT.0.into()); // put the user's text back afterwards
    let mut img = Image::new(123, 45, WHITE);
    img.fill((0, 0, 0, 0), [1, 2, 3]);
    export::copy_to_clipboard(&img).unwrap();
    let dib = clipboard::read(CF_DIB.0.into()).unwrap();
    let opted_out = || {
        ["CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"]
            .map(|name| clipboard::read(clipboard::format(name)).map(|data| data[..4].to_vec()))
    };
    let image_flags = opted_out();
    export::copy_text_to_clipboard("Region us-east-1").unwrap();
    let copied = clipboard::read(CF_UNICODETEXT.0.into()).unwrap();
    let text_flags = opted_out();
    clipboard::restore(saved.as_deref());

    let number = |at: usize| i32::from_le_bytes(dib[at..at + 4].try_into().unwrap());
    assert_eq!((number(4), number(8)), (123, 45));
    let top_left = 40 + 44 * (123usize * 3).next_multiple_of(4); // the last row in the bitmap is the top one
    assert_eq!(dib[top_left..top_left + 3], [3, 2, 1]);
    let zero = Some(vec![0; 4]);
    assert_eq!((image_flags, text_flags), ([zero.clone(), zero.clone()], [zero.clone(), zero]));
    let expected: Vec<u8> = "Region us-east-1\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(copied[..expected.len()], expected);
}

mod clipboard {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::*;
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows::core::HSTRING;

    pub fn format(name: &str) -> u32 {
        unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) }
    }

    fn open() {
        while unsafe { OpenClipboard(None) }.is_err() {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    pub fn read(format: u32) -> Option<Vec<u8>> {
        open();
        unsafe {
            let data = GetClipboardData(format).ok().map(|handle| {
                let block = HGLOBAL(handle.0);
                let bytes = std::slice::from_raw_parts(GlobalLock(block).cast::<u8>(), GlobalSize(block)).to_vec();
                let _ = GlobalUnlock(block);
                bytes
            });
            let _ = CloseClipboard();
            data
        }
    }

    pub fn restore(text: Option<&[u8]>) {
        match text {
            Some(bytes) => {
                let utf16: Vec<u16> = bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
                let end = utf16.iter().position(|&c| c == 0).unwrap_or(utf16.len());
                redactshot::export::copy_text_to_clipboard(&String::from_utf16_lossy(&utf16[..end])).unwrap();
            }
            None => {
                open();
                let _ = unsafe { EmptyClipboard() };
                let _ = unsafe { CloseClipboard() };
            }
        }
    }
}
