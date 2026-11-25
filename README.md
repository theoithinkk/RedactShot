# RedactShot

RedactShot is a Windows region-screenshot tool that finds credentials and personal data with on-device OCR and blacks them out before the image ever leaves memory.

I built it to document work in the AWS root console without leaking access keys, account IDs or the root email in screenshots.

**Scope:** v1 is focused on AWS: credentials, account identifiers and the personal data the AWS console shows (emails, phone numbers, public IPs). The goal is all personal data; see the [roadmap](#roadmap).

## Demo

A fake "My security credentials" page, rendered in Edge and filled with AWS's published example values. Press Ctrl+Shift+S, drag over the page, and this is what comes out.

**Before:** what a normal screenshot would leak.

![Before: account ID, root email, canonical user ID, MFA ARN, access key, secret key, session token and public IP all readable](docs/before.png)

**Review window:** about a second later every sensitive value is boxed. Hover a box to see why it was caught, click to turn one off, drag to add one, then Copy or Save.

![The review window with 11 redactions and the Fill, Clear all, Save as, Save and Copy controls](docs/review-window.png)

**After, Black fill:**

![After with black boxes](docs/after-black.png)

**After, Match background:** each box takes the colour around it, so the page looks clean but still holds nothing of the original text.

![After with boxes that blend into the page](docs/after-match.png)

What it caught here, and why: account ID (12-digit pattern), root email (email pattern), account name (from the terms list), canonical user ID, secret key and session token (high-entropy tokens and their field labels), MFA ARN (ARN pattern), access key ID (AKIA prefix) and the public IP (public address only, so the private VPC range would stay readable). Headings, buttons, dates, the region, the instance ID and the policy name stay readable.

## Install (one command)

From the RedactShot folder in PowerShell. No admin rights needed:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

This replaces the screenshot tool for your user account. It:

1. creates its own `.venv` (so another tool's Python updating cannot break it) and installs `requirements.txt`
2. adds a Startup shortcut, so RedactShot starts at every login
3. starts it now: Ctrl+Shift+S, Win+Shift+S and PrintScreen open RedactShot instead of Edge's web capture or Snipping Tool

Run it again after pulling changes; it restarts RedactShot with the new code. Options:

| Command | Effect |
| --- | --- |
| `.\install.ps1 -KeepOsShortcuts` | Take only Ctrl+Shift+S; leave Win+Shift+S and PrintScreen to Windows |
| `.\install.ps1 -Uninstall` | Stop it and remove it from Startup; Windows' own shortcuts come back |

Then list the identifiers no pattern can recognise (your account ID, root email and account name):

```powershell
notepad "$env:APPDATA\RedactShot\terms.txt"
```

Run the tests (they use the real Windows OCR and briefly use the clipboard, then restore its text):

```powershell
.\.venv\Scripts\python.exe test_redactshot.py
```

## Using it

| Key or action | Effect |
| --- | --- |
| Ctrl+Shift+S, Win+Shift+S, PrintScreen | Freeze the screen and show the capture overlay |
| Drag | Select the region. Esc, right-click or a plain click cancels |
| Click a box | Turn that redaction off (dashed red outline) or back on |
| Drag on the image | Add your own box |
| Hover a box | The status bar says why it was redacted |
| Fill | Box colour: Black, Match background (each box takes the colour around it, so it blends into the page), Pick from image (eyedropper), or a custom colour. Remembered for next time |
| Clear all / Restore all | Turn every redaction off, or all back on |
| Copy, Enter or Ctrl+C | Copy to the clipboard |
| Save or Ctrl+S | Save to the last folder (default `~\Pictures\RedactShot`) |
| Save as... | Choose folder and name; the folder is remembered |
| Esc | Close without exporting (or leave the eyedropper) |

The thin blue outline around each box is only in the preview, so blended boxes stay visible while you review; it is not exported.

The terms list in `%APPDATA%\RedactShot\terms.txt` takes one identifier per line, `#` for comments. It is created with instructions on first run.

## How it works

1. **Shortcuts.** A background thread registers Ctrl+Shift+S with `RegisterHotKey` and installs a `WH_KEYBOARD_LL` keyboard hook for Win+Shift+S and PrintScreen. The hook swallows those keys so Snipping Tool never opens, and taps an unused key (VK 0xE8) so releasing Win does not open Start. The thread only puts events on a queue; the Tk thread polls it every 50 ms.
2. **Capture.** The whole virtual screen is grabbed into memory first, then shown dimmed in a borderless topmost window. You drag a rectangle and the crop is taken from the frozen grab.
3. **OCR.** A worker thread runs `Windows.Media.Ocr` on the crop upscaled 2x, 3x and 3.5x. Word boxes are mapped back to crop pixels.
4. **Detection** is a pure function from OCR lines to boxes. Rules:
   - AWS access key IDs (AKIA, ASIA and the other prefixes, tolerant of OCR length errors and I/l swaps).
   - 12-digit account IDs, including 4-4-4 groups split across several OCR words and digits misread as letters (O, I, l, S, B).
   - ARNs.
   - Email addresses.
   - Public IPv4 addresses.
   - Phone numbers.
   - High-entropy tokens (secret keys, session tokens, 64-hex canonical IDs, MFA seeds) and colon-hex fingerprints.
   - The value beside or below specific field labels such as "Secret access key" or "Account ID".
   - Your terms, with fuzzy matching.
5. **Review.** The crop is shown with the boxes drawn exactly as they will be exported. Export buttons stay disabled until the scan finishes.
6. **Export.** Solid black rectangles are burned into a copy. The copy goes to the clipboard as CF_DIB, opted out of clipboard history and cloud sync, or is saved as a metadata-free PNG.

## Threat model

**Protects against:** accidentally publishing credentials or personal data in documentation screenshots. That covers keys, account IDs, ARNs, emails, public IPs and phone numbers you did not notice in the frame, whether the image goes to a blog, GitHub, a ticket or chat.

**Does not protect against:**
- OCR misses. Text OCR cannot read is not detected: very small or stylised fonts, text inside images or icons, text over busy backgrounds, and lines the engine skips. The review step exists because of this.
- Values with no pattern and no label, unless they are in terms.txt.
- An attacker on the machine. The unredacted capture is in process memory, and memory can reach the pagefile or a crash dump.
- What is visible on your screen while you take the shot.

## Design decisions

- **On-device OCR.** Sending an unredacted root-console screenshot to a cloud OCR API would itself be the leak. Windows ships an offline OCR engine, so nothing leaves the machine.
- **Solid boxes, never blur or pixelation.** Pixelated text can be reconstructed (the Depix tool does it for mosaicked passwords). A solid fill carries no information.
- **"Match background" instead of blur.** For screenshots that should look clean, each box is filled with the median colour of a thin ring just outside it. It blends in like a blur would, but it is still one flat colour, and it is sampled only from pixels outside the box, so it says nothing about what was underneath.
- **The original never touches disk.** The full-screen grab and the crop exist only in memory, are never written to temp files or the clipboard, and are dropped when the review closes. Only the redacted copy is exported.
- **The scan must finish before export.** Copy and Save are disabled while "Scanning..." is shown, so a quick Enter cannot export an unredacted image.
- **Terms file outside the repo.** Your real account ID and email have to be written somewhere. `%APPDATA%\RedactShot\terms.txt` cannot be committed by accident, and it warns against putting secret keys in it.
- **Clipboard history opt-out.** The clipboard copy sets `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` to 0. If a redaction was missed, the image at least does not persist in Win+V or sync to other devices.
- **OCR failure is never silent.** If OCR is unavailable or crashes, a red banner says nothing was auto-redacted. You can still draw boxes and export, but you are never told an image is clean when it was not scanned.
- **Whole-word redaction.** Boxes always cover complete OCR words. Slicing inside a word depends on per-character positions OCR does not report reliably, and a box that is slightly too big is better than half a key.
- **Several OCR scales.** Each scale makes different mistakes; a line read at 3x can vanish entirely at 2x. On 40 synthetic console renders (Segoe UI, Arial, Tahoma and Verdana at 12 to 16 px, light and dark, 240 planted secrets):
  - 2x alone missed 12
  - 2x + 3x missed 6
  - 2x + 3x + 3.5x missed 3, then 1 after adding the "Public IPv4" label
  - no false-positive boxes on the harmless text

  Cost is about 0.3 to 0.9 s for a typical region and about 2.2 s for a dense full-screen crop.

  The same check on a fake security-credentials page rendered by headless Edge (100% and 125% scaling, light and dark) covered every planted value: account ID, root email, account name from terms.txt, canonical user ID, MFA ARN, access key ID, secret key, session token and public IP. Headings, buttons, dates, regions, instance IDs and policy names stayed readable. The one over-redaction was the "Public IPv4" label rule, which blacked out the rest of that line.
- **Specific labels only.** "Secret access key" is a label; "access key" or "password" is not, because those words appear on buttons such as "Create access key".
- **Labels must look like field labels.** A label counts only near the start of its line or cell and not at the end of a sentence. The first real IAM screenshot blacked out a help sentence because it contained "MFA device."; now prose stays readable.
- **What a label reveals is redacted everywhere.** A value found under a label (an account name has no pattern) is also blacked out wherever else it appears in the same shot. The first real screenshot caught the account name under "Account name" but left it in the top-right account menu.
- **Split ARNs are covered to the end of their cell.** ARNs never contain spaces, so words after one in the same cell are an ARN that OCR broke apart. They get their own box, so they can be turned off separately.
- **Global hotkey plus low-level hook.** A registered hotkey is delivered before any app sees the keys, so it beats Edge's own Ctrl+Shift+S web capture. Registering it also serves as the single-instance check. The hook is reinstalled after every capture because Windows silently removes a low-level hook that once responds too slowly.
- **Per-monitor DPI awareness.** It is set before Tk starts, so screen, window and image coordinates are all physical pixels and the selection matches the crop.

## Roadmap

v1 is AWS-focused on purpose: one well-tested domain first. Later versions widen detection to all personal data, still on-device:

- **Other credentials:** GCP and Azure keys, GitHub, Slack and Stripe tokens, private keys, JWTs and passwords shown in plain text.
- **Financial data:** card numbers checked with the Luhn algorithm, IBANs and bank account numbers.
- **Government IDs:** passport numbers and national IDs, including Philippine formats (TIN, SSS, PhilHealth, UMID).
- **Names, addresses and dates of birth:** these have no fixed pattern, so they need an on-device NER model (for example Microsoft Presidio's analyzer) rather than regex.
- **Visual PII:** faces, QR codes and barcodes, signatures.
- **Detection profiles:** choose AWS, General PII or All, so a docs screenshot is not over-redacted.

## Limitations and what was skipped

- **No tray icon.** Start and stop it from PowerShell or the Startup shortcut. Worth adding if it should show that it is running.
- **No sub-word redaction.** A long word containing an account ID is blacked out whole.
- **English OCR only.** It uses the user-profile OCR language and falls back to en-US; non-English UI text was not tested.
- **Mixed-DPI multi-monitor is untested.** It was tested on a single 1920x1200 display at 125% scaling. Negative virtual-screen origins are handled in code but not exercised on real hardware.
- **Known false negatives:**
  - Lines the OCR engine skips at every scale (one ARN line in the sweep above).
  - An IP whose dots OCR drops when it has no "Public IPv4" label.
  - A value in a separate column to the right of its label (a wide gap) with no recognisable pattern; use terms.txt.
  - Secrets wrapped across lines.
- **Known false positives:**
  - Words after an ARN in a sentence, up to the next column break (the split-ARN rule).
  - A label at the start of a line that is really prose ("Account name must be unique...").
  - Long hashes and ETags, which look like secrets.
  - Words OCR glues into one 16+ character mixed-case token.
- **Other OS shortcuts are taken too.** Alt+PrintScreen and Win+PrintScreen also open RedactShot instead of the Windows tools.
- **The capture overlay and review window are not in the automated tests.** They were checked with an in-process smoke test and a live hotkey check.
