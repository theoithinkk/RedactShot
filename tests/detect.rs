//! The detection rules, fed with hand-built OCR lines. All values are fake or AWS documentation examples.
mod common;

use common::{BASE64, JWT, Rng, SIZE, covered_words, fake_pem, fake_tokens, line, line_at, page};
use redactshot::detect::{
    PAD, add_qr_lines, clean_payload, detect, detect_qr, fill_gaps, join_rows, merge_boxes, ocr_text, qr_reasons,
};
use redactshot::{Line, Word};

const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"; // AWS documentation example

fn hidden(text: &str, terms: &[&str]) -> Vec<String> {
    covered_words(&[line(text)], terms)
}

/// Exactly these words of the line are covered.
#[track_caller]
fn assert_hidden(text: &str, expected: &[&str]) {
    assert_eq!(hidden(text, &[]), expected, "in {text:?}");
}

#[track_caller]
fn assert_all_hidden(text: &str) {
    assert_hidden(text, &words(text));
}

#[track_caller]
fn assert_clean(texts: &[&str]) {
    for text in texts {
        assert_eq!(hidden(text, &[]), [""; 0], "{text:?} should stay readable");
    }
}

fn words(text: &str) -> Vec<&str> {
    text.split_whitespace().collect()
}

fn word(text: &str, x: f64, w: f64) -> Word {
    Word { text: text.to_owned(), x, y: 10.0, w, h: 14.0 }
}

fn has_reason(boxes: &[redactshot::Found], reason: &str) -> bool {
    boxes.iter().any(|(_, found)| found.contains(reason))
}

#[test]
fn access_key_id() {
    assert_hidden("Key AKIAIOSFODNN7EXAMPLE active", &["AKIAIOSFODNN7EXAMPLE"]);
    assert_all_hidden("AKIAlOSFODNN7EXAMPLE"); // OCR read I as l
    assert_all_hidden("ASIAY34FZKBOKMUTVV7A");
    assert_all_hidden("AKIAIOSFODNN7EXAMPL"); // OCR dropped a character
    assert!(has_reason(&detect(&[line("AKIAIOSFODNN7EXAMPLE")], SIZE, &[]), "access key"));
    assert_clean(&["AKIA is the prefix of long-term keys"]);
}

#[test]
fn account_id() {
    assert_all_hidden("123456789012");
    assert_hidden("Account 1234-5678-9012", &["1234-5678-9012"]);
    assert_all_hidden("1234 - 5678 - 9012"); // OCR split one ID into five words
    assert_hidden("ID 1234 5678 9012", &["1234", "5678", "9012"]);
    assert_all_hidden("1234567B9O12"); // OCR confusion: B for 8, O for 0
    assert_all_hidden("1234-S678-90l2");
    assert_all_hidden("https://123456789012.signin.aws.amazon.com/console");
    assert_clean(&[
        "2026-11-25",
        "Created 2026-11-25 10:15:32",
        "us-east-1",
        "aws-hardening-lab-2026",
        "console.aws.amazon.com/iam/home?region=us-east-1",
        "1732530000000",
        "i-0abcd1234ef567890",
        "Page 1 of 12",
    ]);
}

#[test]
fn arn() {
    assert_all_hidden("arn:aws:iam::123456789012:root");
    assert_hidden("ARN arn:aws:s3:::my-bucket/logs/2026", &["arn:aws:s3:::my-bucket/logs/2026"]);
    assert_all_hidden("arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess");
    assert_all_hidden("am:aws:iam::aws:policy/ReadOnlyAccess"); // OCR read rn as m
    // Seen live: OCR split an MFA ARN and the device name's tail stayed readable.
    assert_all_hidden("arn:aws:iam:: 123456789012:mfa/theo- main");
    assert_all_hidden("arn:aws:iam::123456789012:mfa/theo main"); // underscore dropped by OCR
    assert_all_hidden("arn : :123456789012 :role/Admin"); // OCR dropped "aws:iam"
    assert_clean(&["Learn: 12 lessons", "arn: see the glossary"]);
    // The cell ends at a column break; the next column stays readable.
    let mut cell = line("arn:aws:iam::123456789012:mfa/theo main");
    cell.push(word("Applicable", 900.0, 80.0));
    assert_eq!(covered_words(&[cell], &[]), ["arn:aws:iam::123456789012:mfa/theo", "main"]);
}

#[test]
fn email() {
    assert_hidden("Root user root@example.com", &["root@example.com"]);
    assert_hidden("Contact theo.g+aws@mail.example.org", &["theo.g+aws@mail.example.org"]);
    assert_clean(&["Sign in with email", "Version 2.0.1"]);
}

#[test]
fn public_ip() {
    assert_hidden("Public IPv4 54.239.28.85", &["54.239.28.85"]);
    assert_hidden("Endpoint 52.94.236.248/32", &["52.94.236.248/32"]);
    assert_clean(&[
        "Allow 203.0.113.0/24", // documentation range is not global
        "VPC CIDR 10.0.0.0/16",
        "172.31.0.0/16",
        "192.168.1.10",
        "127.0.0.1",
        "0.0.0.0/0",
        "169.254.169.254",
        "Version 10.0.19045.1234",
        "100.64.0.1",
        "8.8.8.08",
    ]);
}

#[test]
fn phone() {
    assert_hidden("Phone +1 206-555-0100", &["+1", "206-555-0100"]);
    assert_hidden("Call (206) 555-0100", &["(206)", "555-0100"]);
    assert_all_hidden("+63 917 123 4567");
    assert_all_hidden("206-555-0100");
    assert_clean(&["2026-11-25", "10:15:32", "UTC+08:00", "Nov 25, 2026, 10:15 (UTC+08:00)", "v1.2.3"]);
}

#[test]
fn secrets() {
    assert_hidden(&format!("Secret {SECRET_KEY}"), &[SECRET_KEY]);
    assert_all_hidden("wJaIrXUtnFEMl/K7MDENG/bPxRfiCYEXAMPLEKEY"); // as OCR actually read it
    assert_all_hidden("bPxRfiCYEXAMPLEKEY"); // digit-free fragment if OCR splits at a slash
    assert_all_hidden("79a59df900b949e55d96a1e698fbacedfd6e09d98eacf8f8d5218e7cd47ef2be"); // canonical user ID
    assert_all_hidden("IQoJb3JpZ2luX2VjEJr//////////wEaCXVzLWVhc3QtMSJGMEQCIBx"); // session token start
    assert_hidden("Secret: JBSWY3DPEHPK3PXP", &["JBSWY3DPEHPK3PXP"]); // virtual MFA seed
    assert_all_hidden("1f:51:ae:28:bf:89:e9:d8:1f:25:5d:37:2d:7d:b8:ca"); // key fingerprint
    assert_all_hidden("1f:51:ae:28 :bf:89:e9:d8:1f:25"); // with an OCR-inserted space
}

#[test]
fn secrets_after_an_assignment() {
    // No space before the value, so it is one word.
    for form in [
        "AWS_SECRET_ACCESS_KEY=%s",
        "AWS_SECRET_ACCESS_KEY=\"%s\"",
        "$env:AWS_SECRET_ACCESS_KEY='%s'",
        "aws_secret_access_key=%s",
        "--from-literal=secret_key=%s",
        "\"SecretAccessKey\":\"%s\",",
    ] {
        assert_all_hidden(&form.replace("%s", SECRET_KEY));
    }
    let mut rng = Rng::new(1);
    for _ in 0..500 {
        assert_all_hidden(&format!("AWS_SECRET_ACCESS_KEY={}", rng.pick(BASE64, 40)));
    }
}

#[test]
fn names_and_paths_are_not_secrets() {
    assert_clean(&[
        "AWS_DEFAULT_REGION=ap-southeast-1",
        "AWS_PROFILE=administrator",
        "--instance-ids=i-0abcd1234efgh5678",
        "LOG_DIR=/var/lib/docker2/overlay2",
        "\"Status\":\"Active\",",
        "https://example.com/?page=AmazonEC2FullAccess",
        "AmazonEC2FullAccess",
        "AmazonS3ReadOnlyAccess",
        "CloudWatchLogsFullAccess",
        "IAMUserChangePassword",
        "AWSServiceRoleForSupport",
        "Securitycredentials",
        "/var/lib/docker2/overlay2",
        "Create access key",
        "Password",
        "Security credentials",
        "Retrieve access keys",
        "Multi-factor authentication (MFA)",
        "10:15:32",
        "aa:bb:cc:dd:ee:ff",
    ]);
}

#[test]
fn tokens_with_a_prefix() {
    for seed in 0..30 {
        for (name, token) in fake_tokens(&mut Rng::new(seed)) {
            assert_hidden(&format!("Value {token} rest"), &[&token]);
            assert!(!qr_reasons(&token, &[]).is_empty(), "{name} in a QR code"); // the same rules run on QR payloads
        }
    }
    let github = &fake_tokens(&mut Rng::new(1))[0].1;
    let boxes = detect(&[line(github)], SIZE, &[]);
    assert!(boxes[0].1.contains("GitHub token"), "the reason names the kind of token: {boxes:?}");
}

/// As OCR returns them: underscores lost, one token split into several words, I and l swapped.
#[test]
fn damaged_tokens() {
    let body = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF3hJ6";
    let (a, b, c) = (&body[..9], &body[9..20], &body[20..]);
    assert_hidden(&format!("ghp {body} ok"), &["ghp", body]);
    assert_hidden(&format!("ghp_{a} {b} {c} ok"), &[&format!("ghp_{a}"), b, c]);
    let (start, end) = (format!("11{}", &body[..20]), format!("{body}{}xyz", &body[..20]));
    assert_hidden(&format!("github pat {start} {end} ok"), &["github", "pat", &start, &end]);
    let google = ["Al", "zaSy", &body[..33]].concat();
    assert_hidden(&format!("{google} ok"), &[&google]);
    let path = format!("corn/services/T0AB3CD4E5F/B0CD4EF5G6H/{}", &body[..24]);
    assert_hidden(&format!("https://hooks.s1ack. {path} ok"), &["https://hooks.s1ack.", &path]);
    let [header, payload, signature] = JWT;
    let (sign, ature) = signature.split_at(20);
    assert_hidden(&format!("Bearer {header} . {payload} {sign} {ature}"), &[header, ".", payload, sign, ature]);
    let tail = format!("E4F-1234567890123-{}", "0a1b2c3d4e5f".repeat(4));
    let slack = ["xapp", "-1"].concat();
    assert_hidden(&format!("{slack} -A0B1C2D3 {tail} ok"), &[&slack, "-A0B1C2D3", &tail]);
    // The prefix misread altogether: what is left is still a long random word.
    assert_all_hidden(&["Ai2a", "Sy-3kPq8Z_x", &body[..23]].concat());
}

#[test]
fn token_near_misses() {
    let placeholder = ["ghp", "_", &"x".repeat(36)].concat();
    assert_clean(&[
        "Classic tokens start with ghp_ and are 40 characters long",
        &placeholder,
        "GitHub PAT expires 2026-11-25",
        "github pat documentation 2026",
        "ghostwriter2026 ghosts gopher",
        "Keys start with AIza and have 39 characters",
        "AIza 39-character keys",
        "Shota Aizawa 2026",
        "Set SLACK_TOKEN=xoxb-your-token-here",
        "https://hooks.slack.com/services/... goes here",
        "ya29. prefix",
        "AccountKey=<your key>",
        "sig = hashlib.sha256(data).hexdigest()",
        "eyJ is how a JSON web token starts",
        "commit 3f2a9c81d4e5",
        "72f988bf-86f1-41af-91ab-2d7cd011db47",
        "Screenshot_2026-11-25_at_10.15.32_AM.png",
        "Meta-Llama-3.1-8B-Instruct-Q4_K_M.gguf",
        "AmazonEC2ContainerRegistryReadOnly-v2",
        "S3-Outposts_GetBucketACL-2006-03-01",
        "Win32_OperatingSystem.LastBootUpTime",
    ]);
}

#[test]
fn wrapped_tokens() {
    let text = JWT.join(".");
    let rows = [&text[..50], &text[50..100], &text[100..]];
    let mut lines = page(&rows);
    lines.push(line_at("PS C:\\lab> git status", 10, 70));
    assert_eq!(covered_words(&lines, &[]), rows);
    // A terminal wraps back to its left edge, not to where the token started.
    let rows = [&text[..28], &text[28..78], &text[78..]];
    let lines = page(&[format!("Authorization: Bearer {}", rows[0]).as_str(), rows[1], rows[2]]);
    assert_eq!(covered_words(&lines, &[]), rows);
    // Text under a complete token is not a continuation.
    let lines = page(&[text.as_str(), "aws-hardening-lab-2026 is ready", "Done in 3 seconds"]);
    assert_eq!(covered_words(&lines, &[]), [text]);
}

#[test]
fn private_key_block() {
    let mut pem = fake_pem(&mut Rng::new(4), 10);
    // Lines that do not look random at all are covered too, and what surrounds the block is not.
    pem[3] = "A".repeat(64);
    pem[6] = "misread as some words".to_owned();
    let mut text = vec!["PS C:\\lab> cat key.pem".to_owned()];
    text.extend(pem.clone());
    text.extend(["PS C:\\lab> git status", "On branch main"].map(str::to_owned));
    let lines = page(&text);
    assert_eq!(covered_words(&lines, &[]), words(&pem.join(" ")));

    // A line the engine never returned is still inside the block's box.
    let mut without = lines.clone();
    let missing = without.remove(5).remove(0);
    let holds = |&((x0, y0, x1, y1), _): &redactshot::Found| {
        f64::from(x0) <= missing.x
            && f64::from(y0) <= missing.y
            && f64::from(x1) >= missing.x + missing.w
            && f64::from(y1) >= missing.y + missing.h
    };
    assert!(detect(&without, SIZE, &[]).iter().any(holds));

    // END, or BEGIN, outside the crop.
    assert_eq!(covered_words(&lines[..9], &[]), words(&pem[..8].join(" ")));
    assert_eq!(covered_words(&lines[6..], &[]), words(&pem[5..].join(" ")));
    let mut cut = lines[..5].to_vec();
    cut.push(line_at("Remember to rotate the key", 10, 110));
    cut.push(line_at("every ninety days", 10, 130));
    assert_eq!(covered_words(&cut, &[]), words(&pem[..4].join(" ")));
    assert!(qr_reasons(&clean_payload(&pem.join("\n")), &[]).contains("private key"));
}

#[test]
fn public_keys_are_not_private_keys() {
    for word in ["PUBLIC KEY", "CERTIFICATE"] {
        let rows = [format!("-----BEGIN {word}-----"), "abcdefgh".to_owned(), format!("-----END {word}-----")];
        assert_eq!(covered_words(&page(&rows), &[]), [""; 0]);
    }
    assert_clean(&["begin private key rotation in 30 days", "The file holds a PRIVATE KEY you must protect"]);
}

#[test]
fn card_numbers() {
    // Numbers published by payment processors for testing.
    assert_hidden("Card 4242 4242 4242 4242 exp 12/28", &["4242"; 4]);
    assert_hidden("Card 4242 4242 4242 4242 123", &["4242"; 4]); // not swallowed by the security code
    assert_hidden("Paid with 5555555555554444 today", &["5555555555554444"]);
    assert_all_hidden("2223-0031-2200-3222");
    assert_all_hidden("3782 822463 10005");
    assert_all_hidden("6011111111111117");
    assert_all_hidden("36227206271667");
    assert_all_hidden("4242 4242 4242 4243"); // one digit misread: the grouping alone is enough
    assert_hidden("4242 4242 4242 424Z", &["4242"; 3]); // still caught, by the account ID rule
    assert!(qr_reasons("4242424242424242", &[]).contains("payment card number"));
    assert_clean(&[
        "Order 4500123412341234",
        "Order number 4111111111111112", // no Luhn check digit
        "IMEI 356938035643809",
        "1732530000000000",
        "1732530000000000000",
        "Invoice 9011000990139424",
        "0.4242424242424242",
        "Build 4242424242",
    ]);
}

#[test]
fn digits_of_other_scripts() {
    // 4242424242424242 with its last digits in Arabic-Indic and in full-width form.
    assert_all_hidden("42424242424242\u{664}\u{ff12}");
    assert_clean(&["42424242424242\u{664}\u{ff13}"]);
}

#[test]
fn label_on_the_same_line() {
    assert_hidden("Account name theo-security-lab", &["theo-security-lab"]);
    assert_hidden("Account name: theo lab", &["theo", "lab"]);
    assert_hidden("Session token value-without-pattern", &["value-without-pattern"]);
    assert_hidden("Public IPv4 5423928.85", &["5423928.85"]); // OCR dropped the dots
    // The value starts in the label's last word, as OCR reads AWS_SECRET_ACCESS_KEY=... in a terminal font.
    assert_hidden("AWS SECRET ACCESS KEY=X7 9Syl PNm4", &["KEY=X7", "9Syl", "PNm4"]);
    assert_hidden("AWS SECRET ACCESS KEY=w\u{fffd}a1rXUtnFEM1/plain", &["KEY=w\u{fffd}a1rXUtnFEM1/plain"]);
    assert_hidden("Account ID: value", &["value"]); // nothing after the colon in that word
    // A column break (wide gap) is not "right of the label".
    let mut header = line("Access key ID");
    header.push(word("Created", 600.0, 56.0));
    assert_eq!(covered_words(&[header], &[]), [""; 0]);
}

#[test]
fn label_above() {
    let lines = [
        line("Canonical user ID"),
        line_at("plain value", 10, 32),
        line_at("Other text", 10, 200),
        line_at("unrelated", 900, 32),
    ];
    assert_eq!(covered_words(&lines, &[]), ["plain", "value"]);
    // Only the nearest line below counts.
    let lines = [line("Account name"), line_at("first", 10, 30), line_at("second", 10, 36)];
    assert_eq!(covered_words(&lines, &[]), ["first"]);
    // Generic labels are not labels: a button followed by text stays readable.
    assert_eq!(covered_words(&[line("Create access key"), line_at("Your keys", 10, 30)], &[]), [""; 0]);
    let lines = [line("AWS account ID"), line_at("plain value", 10, 32)];
    assert_eq!(covered_words(&lines, &[]), ["plain", "value"]);
}

#[test]
fn label_words_in_prose_are_not_labels() {
    // Seen live: this IAM help sentence was blacked out because it contains "MFA device."
    assert_clean(&[
        "Use MFA to increase the security of your AWS environment. Signing in with MFA requires \
         an authentication code from an MFA device. Each user can have a maximum of 8 MFA devices",
        "Sign in with your account ID or alias",
        "MFA device. Each user can have up to 8",
    ]);
    let wrapped = page(&["an authentication code from an MFA device", "Each user can have"]);
    assert_eq!(covered_words(&wrapped, &[]), [""; 0]);
}

#[test]
fn labelled_value_is_redacted_everywhere() {
    // Seen live: the account name was caught under "Account name" but not in the account menu.
    let lines =
        [line_at("acme-docs-lab root", 1200, 5), line_at("Account name", 10, 100), line_at("acme-docs-lab", 10, 122)];
    assert_eq!(covered_words(&lines, &[]), ["acme-docs-lab", "acme-docs-lab"]);
    assert_clean(&["acme-docs-lab"]); // no label in the frame, nothing to learn
}

#[test]
fn user_terms() {
    assert_eq!(hidden("Bucket theo-securlty-lab ok", &["theo-security-lab"]), ["theo-securlty-lab"]);
    assert_eq!(hidden("Owner Theodore Garcia admin", &["Theodore Garcia"]), ["Theodore", "Garcia"]);
    assert_eq!(hidden("theolab-prod-bucket", &["theolab"]), ["theolab-prod-bucket"]);
    assert_eq!(hidden("Account 1l1122223333", &["111122223333"]), ["1l1122223333"]);
    assert_eq!(hidden("label lab", &["lab"]), ["lab"]); // short terms match whole words only
    assert_clean(&["Nothing to see here"]);
    assert_eq!(hidden("Owner Theodore Garcia admin", &["# comment"]), [""; 0]);
}

#[test]
fn boxes_are_padded_and_clamped() {
    let id = Word { text: "123456789012".to_owned(), x: 1.0, y: 1.0, w: 90.0, h: 14.0 };
    assert_eq!(detect(&[vec![id]], (80, 12), &[]), [((0, 0, 79, 11), "AWS account ID".to_owned())]);
    let boxes = detect(&[line_at("123456789012", 100, 100)], SIZE, &[]);
    assert_eq!(boxes[0].0, (100 - PAD, 100 - PAD, 196 + PAD, 114 + PAD));
}

#[test]
fn merged_boxes() {
    let found = |rect, reason: &str| (rect, reason.to_owned());
    let merged = merge_boxes(vec![
        found((10, 10, 100, 30), "ARN"),
        found((12, 11, 101, 31), "AWS account ID"),
        found((300, 10, 400, 30), "email address"),
    ]);
    let expected =
        [found((10, 10, 101, 31), "ARN, AWS account ID"), found((300, 10, 400, 30), "email address")];
    assert_eq!(merged, expected);
}

#[test]
fn redacted_text() {
    let lines = [line("Account ID 1234 5678 9012 Region us-east-1"), line_at("Status Active", 10, 40)];
    let secret = (8 * 11 + 10, 0, 8 * 25 + 10, 30); // covers "1234 5678 9012"
    assert_eq!(ocr_text(&lines, &[secret]), "Account ID [redacted] Region us-east-1\nStatus Active");
    assert_eq!(ocr_text(&lines, &[]), "Account ID 1234 5678 9012 Region us-east-1\nStatus Active");
    assert_eq!(ocr_text(&[], &[secret]), "");
}

#[test]
fn joined_rows() {
    // As the engine returned it from a dense table: one account ID as two lines, last half first.
    let split = [line_at("Status Active", 10, 60), line_at("3251-7158", 50, 10), line("1414-")];
    assert_eq!(covered_words(&split, &[]), [""; 0]);
    let joined = join_rows(split.to_vec());
    assert_eq!(ocr_text(&joined, &[]), "Status Active\n1414-3251-7158");
    assert_eq!(covered_words(&joined, &[]), ["1414-3251-7158"]);
    // The next column and the next row stay separate, and real spaces stay spaces.
    let apart = vec![line("Access key ID"), line_at("Created on", 400, 10), line_at("AKIA", 10, 30)];
    assert_eq!(join_rows(apart.clone()), apart);
}

#[test]
fn filled_gaps() {
    let first = [line("Access key ID"), line_at("Created 2026-11-25", 10, 40)];
    let second = [line("Access key ID AKIAIOSFODNN7EXAMPLE"), line_at("Region us-east-1", 10, 25)];
    let filled = fill_gaps(&first, &[&second], SIZE);
    assert_eq!(ocr_text(&filled, &[]), "Access key ID AKIAIOSFODNN7EXAMPLE\nRegion us-east-1\nCreated 2026-11-25");
    // Without the missing value, the label rule blacked out the harmless line below it.
    assert_eq!(covered_words(&filled, &[]), ["AKIAIOSFODNN7EXAMPLE"]);
}

fn payload_reasons(payload: &str, terms: &[&str]) -> Vec<String> {
    let terms: Vec<String> = terms.iter().map(|&term| term.to_owned()).collect();
    qr_reasons(&clean_payload(payload), &terms).into_iter().collect()
}

#[test]
fn qr_payloads_that_must_be_hidden() {
    for payload in [
        "otpauth://totp/Example:root?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        "OTPAUTH-MIGRATION://offline?data=CjEKCkhlbGxv",
        "WIFI:T:WPA;S:Lab;P:hunter2;;",
        "wifi:P:hunter2;S:Lab;;",
        "https://example.com/login?token=abc123",
        "https://example.com/j/5551234?pwd=Zm9vYmFy",
        "https://example.com/#access_token=abc",
        "https://example.com/r?u=https%3A%2F%2Fexample.org%2F%3Ftoken%3Dabc123",
        "https://example.com/r?u=https%253A%252F%252Fexample.org%252F%253Fapi_key%253Dabc123",
        "https://example.com/cb?state=9f8a7b6c5d4e3f2a1b0c",
        "Server: lab\nPassword: hunter2\n",
        "{\"user\": \"lab\", \"secret\": \"x9\"}",
        "AKIAIOSFODNN7EXAMPLE",
        SECRET_KEY,
        "arn:aws:iam::123456789012:role/Admin",
        "https://123456789012.signin.aws.amazon.com/console",
        "https://lab:hunter2@example.com/",
        "mailto:root@example.com",
        "mailto:root%40example.com",
        "tel:+12065550100",
        "BEGIN:VCARD\nFN:Lab\nEMAIL:root@example.com\nEND:VCARD",
        "AKIAIOSF\u{200b}ODNN7EXAMPLE", // split by a zero-width character
    ] {
        assert!(!payload_reasons(payload, &[]).is_empty(), "{payload:?} should be redacted");
    }
    assert_eq!(payload_reasons("https://example.com/lab/start", &["lab"]), ["user term"]);
    assert_eq!(payload_reasons("https://theosecuritylab.example.com", &["theosecuritylab"]), ["user term"]);
}

#[test]
fn qr_payloads_that_stay_readable() {
    for payload in [
        "https://example.com/docs/start?utm_source=poster&page=2",
        "https://example.com",
        "http://example.com/a/b.html#section-2",
        "https://docs.example.com/forms/d/e/1FAIpQLSdXk3vT9mZ2bQ7rN5cW8yH4jL6pA0sD/viewform",
        "https://example.com/watch?v=dQw4w9WgXcQ&t=42",
        "https://example.com/?utm_campaign=autumnfestival2026",
        "https://example.com/reset-password?lang=en",
        "https://example.com/?author=lab&keyword=aws",
        "https://example.com/search?q=cloud+security+engineer+jobs",
        "WIFI:T:nopass;S:Cafe Guest;;",
        "https://example.com/r?u=https%3A%2F%2Fexample.org%2Fdocs",
        "Table 12",
        "",
    ] {
        assert_eq!(payload_reasons(payload, &[]), [""; 0], "{payload:?} should stay readable");
    }
}

#[test]
fn qr_payload_cannot_spoof_the_text() {
    // The right-to-left override would display this as a link that ends in "moc.elpmaxe".
    let spoof = "https://evil.example/\u{202e}example.com\u{2066}\u{200b}\x07";
    assert_eq!(clean_payload(spoof), "https://evil.example/example.com");
    assert_eq!(clean_payload("a\r\nb\u{2028}c\td\0"), "a b c d"); // one line, so it cannot fake other lines
}

/// A code can hold 4,000 characters of an attacker's choice, so no rule may take seconds on any of them.
#[test]
fn hostile_qr_payloads_do_not_hang_the_scan() {
    let started = std::time::Instant::now();
    for piece in ["A1", "A ", "1 ", " :", "a@", "+1 ", "wifi:", "Aa1", "x://", "4242 "] {
        for start in ["", "BEGIN ", "arn", "https://example.com/?"] {
            qr_reasons(&format!("{start}{}", piece.repeat(4000 / piece.len())), &["a".repeat(250)]);
        }
    }
    assert!(started.elapsed().as_secs() < 20, "took {:?}", started.elapsed());
}

#[test]
fn qr_boxes_and_lines() {
    use redactshot::detect::{UNREADABLE, UNREADABLE_REASON};
    let code = |text: &str, x| Word { text: text.to_owned(), x, y: 100.0, w: 80.0, h: 80.0 };
    let codes = [code("https://example.com", 10.0), code(UNREADABLE, 200.0), code("mailto:root@example.com", 400.0)];
    let expected = [
        ((200 - PAD, 100 - PAD, 280 + PAD, 180 + PAD), UNREADABLE_REASON.to_owned()),
        ((400 - PAD, 100 - PAD, 480 + PAD, 180 + PAD), "email address in QR code".to_owned()),
    ];
    assert_eq!(detect_qr(&codes, SIZE, &[]), expected);
    // Stray characters read inside a code give way to its payload.
    let lines: Vec<Line> = vec![line("Scan me"), line_at("%# ;;", 20, 120)];
    assert_eq!(add_qr_lines(lines, &codes[..1]), [line("Scan me"), codes[..1].to_vec()]);
}
