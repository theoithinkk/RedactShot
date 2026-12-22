# RedactShot

RedactShot is a Windows region-screenshot tool that finds credentials and personal data with on-device OCR and blacks them out before the image ever leaves memory.

I built it to document work in the AWS root console without leaking access keys, account IDs or the root email in screenshots.

**Scope:** AWS first: credentials, account identifiers and the personal data the AWS console shows (emails, phone numbers, public IPs). It also covers GitHub, Slack, Google and Azure tokens, JSON web tokens, private keys and payment card numbers. The goal is all personal data; see the [roadmap](#roadmap).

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
| Shift+PrintScreen | Capture the last region again and go straight to the review window. If there is no last region, or its monitor is gone, the overlay opens |
| Drag in the overlay | Select a region. Esc or right-click cancels |
| Click in the overlay | Capture the outlined window under the cursor. A click where there is no window cancels |
| F in the overlay | Capture the whole monitor under the cursor |
| R in the overlay | Capture the last region again. Works however the overlay was opened, so also with `-KeepOsShortcuts` |
| Click a box | Turn that redaction off (dashed red outline) or back on |
| Drag on the image | Add your own box |
| Hover a box | The status bar says why it was redacted |
| Fill | Box colour: Black, Match background (each box takes the colour around it, so it blends into the page), Pick from image (eyedropper), or a custom colour. Remembered for next time |
| Clear all / Restore all | Turn every redaction off, or all back on |
| Text | Show all the text OCR read in the shot, to select and copy. Redacted words show as `[redacted]` and follow the boxes: turn a box off and its text appears. Text copies stay out of clipboard history too |
| A QR code in the shot | Its link or text appears as a line in the Text view. It is shown only, never opened. If it holds something sensitive, such as an MFA seed, the whole code is boxed like any other secret. A code that is found but cannot be read is boxed too, and a red banner says so |
| Copy, Enter or Ctrl+C | Copy to the clipboard |
| Save or Ctrl+S | Save to the last folder (default `~\Pictures\RedactShot`) |
| Save as... | Choose folder and name; the folder is remembered |
| Esc | Close without exporting (or leave the eyedropper) |

The thin blue outline around each box is only in the preview, so blended boxes stay visible while you review; it is not exported.

The terms list in `%APPDATA%\RedactShot\terms.txt` takes one identifier per line, `#` for comments. It is created with instructions on first run.

## How it works

1. **Shortcuts.** A background thread registers Ctrl+Shift+S with `RegisterHotKey` and installs a `WH_KEYBOARD_LL` keyboard hook for Win+Shift+S and PrintScreen. The hook swallows those keys so Snipping Tool never opens, and taps an unused key (VK 0xE8) so releasing Win does not open Start. Shift+PrintScreen queues a "repeat" event instead of the ordinary one. The thread only puts events on a queue; the Tk thread polls it every 50 ms.
2. **Capture.** The whole virtual screen is grabbed into memory first, then shown dimmed in a borderless topmost window. You drag a rectangle, click a window, or press F or R, and the crop is taken from the frozen grab. The window list is read before the overlay opens (`EnumWindows`, topmost first), with the bounds Windows actually draws (`DWMWA_EXTENDED_FRAME_BOUNDS`), so the invisible resize border is not in the shot. Minimised and cloaked windows, tool windows, click-through overlays and the desktop are skipped.
3. **OCR.** A worker thread runs `Windows.Media.Ocr` on the crop four times at once, upscaled 1.5x, 2x, 3x and 3.5x with two different resampling filters. Word boxes are mapped back to crop pixels. Each reading is then repaired: pieces of one row that the engine returned as separate lines are joined, and words it skipped are filled in from the other readings. Rows of ink that no reading covered are cut into pieces of about a dozen letters and read once more.
4. **Detection** is a pure function from OCR lines to boxes. Rules:
   - AWS access key IDs (AKIA, ASIA and the other prefixes, tolerant of OCR length errors and I/l swaps).
   - 12-digit account IDs, including 4-4-4 groups split across several OCR words and digits misread as letters (O, I, l, S, B).
   - ARNs.
   - Email addresses.
   - Public IPv4 addresses.
   - Phone numbers.
   - High-entropy tokens (secret keys, session tokens, 64-hex canonical IDs, MFA seeds) and colon-hex fingerprints.
   - GitHub, Slack, Google and Azure tokens, and JSON web tokens, by their prefix. The rule finds the prefix, then follows the rest of the token through the words OCR split it into and the lines it wraps onto.
   - Private key blocks, from the BEGIN line to the END line, as one box.
   - Payment card numbers: a known issuer prefix and length, plus either the Luhn check digit or the usual grouping.
   - Long words that mix upper case, lower case and digits at random, for tokens whose prefix OCR lost.
   - The value beside or below specific field labels such as "Secret access key" or "Account ID".
   - Your terms, with fuzzy matching.

   Each box is then widened to the right until the printed word ends in the pixels, in case OCR read only its start.
5. **QR codes.** `zxing-cpp` decodes every QR code in the crop on the device. The decoded text goes through the same rules, plus rules for MFA seeds (`otpauth://`), Wi-Fi passwords, and passwords or tokens in a link's query string. A hit puts a box over the whole code, and so does a code that was located but could not be decoded.
6. **Review.** The crop is shown with the boxes drawn exactly as they will be exported. Export buttons stay disabled until the scan finishes.
7. **Text.** The OCR reading with the most characters, repaired as above, is kept for the Text view, with one line per QR code. A word is shown as `[redacted]` when its centre is inside a box that is on, and a run of hidden words becomes one `[redacted]`, so the text does not give away how many words or characters were hidden.
8. **Export.** Solid black rectangles are burned into a copy. The copy goes to the clipboard as CF_DIB, opted out of clipboard history and cloud sync, or is saved as a metadata-free PNG.

## Threat model

**Protects against:** accidentally publishing credentials or personal data in documentation screenshots. That covers keys, account IDs, ARNs, emails, public IPs and phone numbers you did not notice in the frame, whether the image goes to a blog, GitHub, a ticket or chat.

**Does not protect against:**
- OCR misses. Text OCR cannot read is not detected: very small or stylised fonts, text inside images or icons, text over busy backgrounds, and lines the engine skips. The review step exists because of this.
- Values with no pattern and no label, unless they are in terms.txt.
- An attacker on the machine. The unredacted capture is in process memory, and memory can reach the pagefile or a crash dump.
- What is visible on your screen while you take the shot.

## Design decisions

**The Text view hides what the image hides.** Copying text out of a screenshot is a second way to leak it, so the text follows the same boxes as the image instead of showing the raw OCR.

- **On-device OCR.** Sending an unredacted root-console screenshot to a cloud OCR API would itself be the leak. Windows ships an offline OCR engine, so nothing leaves the machine.
- **Solid boxes, never blur or pixelation.** Pixelated text can be reconstructed (the Depix tool does it for mosaicked passwords). A solid fill carries no information.
- **"Match background" instead of blur.** For screenshots that should look clean, each box is filled with the median colour of a thin ring just outside it. It blends in like a blur would, but it is still one flat colour, and it is sampled only from pixels outside the box, so it says nothing about what was underneath.
- **The original never touches disk.** The full-screen grab and the crop exist only in memory, are never written to temp files or the clipboard, and are dropped when the review closes. Only the redacted copy is exported.
- **The scan must finish before export.** Copy and Save are disabled while "Scanning..." is shown, so a quick Enter cannot export an unredacted image.
- **Terms file outside the repo.** Your real account ID and email have to be written somewhere. `%APPDATA%\RedactShot\terms.txt` cannot be committed by accident, and it warns against putting secret keys in it.
- **Clipboard history opt-out.** The clipboard copy sets `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` to 0. If a redaction was missed, the image at least does not persist in Win+V or sync to other devices.
- **A failed check is never silent.** If OCR is unavailable or crashes, a red banner says no text was auto-redacted. The same banner says when the QR decoder failed or a code could not be read, below the OCR message if both apply. The two checks fail separately, so a broken OCR engine does not stop QR codes from being covered. You can still draw boxes and export, but you are never told an image is clean when it was not scanned.
- **Repeat stores coordinates, not pixels.** The last region is four numbers in memory, in screen coordinates, and is forgotten when RedactShot exits. It is cut to the screen as it is now, because a monitor may have been unplugged.
- **Clicking a window crops the frozen shot.** It does not ask the window to draw itself, so you get exactly what was on screen, including anything on top of the window. That also means one capture path, and the hint in the overlay cannot end up in the picture.
- **Whole-word redaction.** Boxes always cover complete OCR words. Slicing inside a word depends on per-character positions OCR does not report reliably, and a box that is slightly too big is better than half a key.
- **Several OCR passes, then repair.** Each pass makes different mistakes; a line read at 3x can vanish entirely at 2x. I measured the pipeline on 256 synthetic screens with known contents: console pages, terminal text, grey-on-grey text, crops drawn tightly around one value, and dense full-screen tables. I tuned on 104 of them and kept the other 152 (4,486 planted secrets) to check the result:

  | On the 152 held-out screens | Three passes, no repair | Now |
  | --- | --- | --- |
  | Secrets not fully covered | 432 | 29 |
  | Boxes on harmless text only | 1 | 2 |
  | Characters right in the Text view | 87.9% and 92.1% | 90.8% and 93.9% |

  The two text figures are for two groups of held-out screens, measured separately. These are rendered test screens, so read them as before and after, not as a promise for every real page.

  What made the difference:
  - **Broken rows.** In dense tables the engine often returns `1414-` and `3251-7158` as separate lines, and no rule matches half an account ID. Joining the row fixes it.
  - **Values cut short.** The engine can read `arn:aws:iam.` and drop the account ID after it, in every pass. The box now follows the ink to the end of the word.
  - **Tight crops.** It reads little or nothing in an image one line high, so small crops get a 12-pixel margin.
  - **Two resampling filters.** They fail on different text, so mixing them costs nothing extra.

  Running the passes at the same time made it faster even with one more of them: 0.71 s instead of 0.93 s for a 980x420 page, and 4.4 s instead of 5.8 s for a dense 1900x1000 table (medians on a laptop on battery).

  Tried and dropped because the numbers did not support them: inverting dark themes (the engine reads both the same), greyscale and autocontrast, a margin on every crop, voting between passes on each word (0.2 points of text accuracy), and guessing word spacing for terminal fonts (it broke normal text).

  An earlier check, made before the changes above, on a fake security-credentials page rendered by headless Edge (100% and 125% scaling, light and dark) covered every planted value: account ID, root email, account name from terms.txt, canonical user ID, MFA ARN, access key ID, secret key, session token and public IP. Headings, buttons, dates, regions, instance IDs and policy names stayed readable. The one over-redaction was the "Public IPv4" label rule, which blacked out the rest of that line.
- **Read again what the engine skipped.** Windows OCR drops words it does not believe in, and a long random token is the least believable word there is. On the test screens below it often returned nothing at all for a line with a `ghp_` token, in all four passes, and no rule can match text that was never read. Short pieces of the same line do get read. The extra pass only runs when a row of ink is left over: on 41 of the 256 ordinary test screens. It adds 0.01 s on average and up to 0.3 s.
- **Follow the token, not a regex for the whole of it.** OCR splits a 40-character token into words, drops its underscores and swaps I, l and 1, so an exact pattern misses it. Finding the prefix and then taking what is needed to reach the usual length covers too much rather than too little. Without that, half a token would stay readable. I checked the formats against vendor documentation and the public gitleaks rules. GitHub's 2026 installation tokens, for example, contain a JSON web token and are about 520 characters long instead of 40.
- **Measured on 186 rendered screens** with token lists, wrapped terminal output and private keys, in seven fonts. I tuned on 93 and kept 93, with other values and font sizes, to check the result. A secret here is one printed line, so a private key counts once per line:

  | On the 93 held-out screens | Before | Now |
  | --- | --- | --- |
  | Secret lines not fully covered, of 1,431 | 592 | 106 |
  | More than a fifth of it still readable | 564 | 57 |
  | Boxes on ordinary prose or dates | 0 | 0 |

  Most of what is left is Courier New at small sizes, or a token whose first or last few characters stick out of the box. On the 256 ordinary screens the new rules added no box on harmless text (2 before, 2 now), and missed values went from 31 to 26 of 6,892. Scan time did not change measurably (0.30 s for a 980x420 page, 1.8 s for a dense 1900x1000 table, before and after).
- **A private key is one box.** The lines between BEGIN and END are covered whatever they look like, including any the engine did not read. If END is outside the crop, the box ends at the last line that looks like key material. Public keys and certificates stay visible.
- **Card numbers: Luhn or grouping.** The Luhn check digit removes nine out of ten random numbers, but one digit misread by OCR also makes a real card fail it. So a bare run of digits must pass, while a number printed in a card's own groups (4-4-4-4 or 4-6-5) with an issuer prefix is covered even if it fails. The cost is that a row like `4100 2048 1024 4096` is covered too.
- **A QR code is text too.** An MFA setup page shows its seed as a QR code, so blacking out the letters and leaving the code would still leak it. Sensitive codes are covered whole, because error correction lets a partly covered code still scan. An ordinary link stays visible in the image and the text.
- **QR content is untrusted.** The link is never opened or fetched, and never written to the log. Control, zero-width and right-to-left override characters are removed before it is shown, so hidden characters cannot disguise the address. Lookalike letters, such as a Cyrillic a, are not flagged. If the decoder fails, that is logged and the text is still redacted.
- **An unreadable QR code is covered, not trusted.** The decoder can report codes it located but could not decode. On ordinary screens it also reports table text and icons, so a location only counts if it is an upright square of at least 30 pixels with dark and light in nearly every part. That gave no false alarm on 256 ordinary screens and 100 screens of random icons. On nine screens of nothing but tightly packed ticked checkboxes there was one.
- **zxing-cpp for QR codes.** It works offline, is one 1.2 MB package with no dependencies, and reads Pillow images directly.
- **Specific labels only.** "Secret access key" is a label; "access key" or "password" is not, because those words appear on buttons such as "Create access key".
- **Labels must look like field labels.** A label counts only near the start of its line or cell and not at the end of a sentence. The first real IAM screenshot blacked out a help sentence because it contained "MFA device."; now prose stays readable.
- **What a label reveals is redacted everywhere.** A value found under a label (an account name has no pattern) is also blacked out wherever else it appears in the same shot. The first real screenshot caught the account name under "Account name" but left it in the top-right account menu.
- **Split ARNs are covered to the end of their cell.** ARNs never contain spaces, so words after one in the same cell are an ARN that OCR broke apart. They get their own box, so they can be turned off separately.
- **Global hotkey plus low-level hook.** A registered hotkey is delivered before any app sees the keys, so it beats Edge's own Ctrl+Shift+S web capture. Registering it also serves as the single-instance check. The hook is reinstalled after every capture because Windows silently removes a low-level hook that once responds too slowly.
- **Per-monitor DPI awareness.** It is set before Tk starts, so screen, window and image coordinates are all physical pixels and the selection matches the crop.

## Roadmap

It started AWS-focused on purpose: one well-tested domain first. Later versions widen detection to all personal data, still on-device:

- **Other credentials:** Stripe and other vendors' tokens, and passwords shown in plain text.
- **Financial data:** IBANs and bank account numbers.
- **Government IDs:** passport numbers and national IDs, including Philippine formats (TIN, SSS, PhilHealth, UMID).
- **Names, addresses and dates of birth:** these have no fixed pattern, so they need an on-device NER model (for example Microsoft Presidio's analyzer) rather than regex.
- **Visual PII:** faces, barcodes other than QR codes, signatures.
- **Detection profiles:** choose AWS, General PII or All, so a docs screenshot is not over-redacted.

## Limitations and what was skipped

- **No tray icon.** Start and stop it from PowerShell or the Startup shortcut. Worth adding if it should show that it is running.
- **No sub-word redaction.** A long word containing an account ID is blacked out whole.
- **English OCR only.** It uses the user-profile OCR language and falls back to en-US; non-English UI text was not tested.
- **Mixed-DPI multi-monitor is untested.** It was tested on a single 1920x1200 display at 125% scaling. Negative virtual-screen origins are handled in code but not exercised on real hardware.
- **Known false negatives:**
  - Text the OCR engine skips in every pass. Of the 29 held-out misses above, 16 were in small dense tables and 11 in terminal text.
  - Text cut off at its start: a box is only widened to the right.
  - A QR code the decoder can neither read nor locate is left visible, without a warning. It locates a code when the three corner squares are intact: in tests, every code with 30% of its width covered in the middle was caught. It located none that were blurred by 0.65 of a square or more, had 10% of their squares flipped, or were cut off at the left. Of codes cut off by a fifth at the right or bottom it caught a third. Such codes may still be readable with a better decoder or by hand, so cover them yourself.
  - A secret in the path of a QR link (`https://example.com/reset/<token>`). Long IDs in paths are normal in form and document links, so only the query string is checked for random-looking values.
  - An IP whose dots OCR drops when it has no "Public IPv4" label.
  - A value in a separate column to the right of its label (a wide gap) with no recognisable pattern; use terms.txt.
  - Some wrapped tokens. Following lines are covered if they start at the same left edge as the token or its line and look random. A last fragment of plain letters or plain digits stays readable, and so does a token that wraps right after its prefix. Values with no prefix, such as an AWS secret key, are only caught line by line.
  - The first or last few characters of a token, when OCR misread them.
  - A bare 16-digit card number with a digit OCR misread in every pass.
  - A private key whose BEGIN and END lines are both outside the crop: its lines are only caught where they look random.
- **Known false positives:**
  - Words after an ARN in a sentence, up to the next column break (the split-ARN rule).
  - A label at the start of a line that is really prose ("Account name must be unique...").
  - A public token identifier in the same word as a secret: OCR returns a connection string as one word, so its account name is covered with the key.
  - Three groups of four digits, as in a list of years, look like an account ID, and four can look like a card.
  - Long hashes and ETags, which look like secrets. So do long tracking IDs in a QR link's query string.
  - An instance ID whose hyphen OCR drops, seen in Lucida Console.
  - Words OCR glues into one 16+ character mixed-case token.
- **Other OS shortcuts are taken too.** Alt+PrintScreen and Win+PrintScreen also open RedactShot instead of the Windows tools, and Shift+PrintScreen repeats the last region.
- **A captured window includes what covers it.** Bring it to the front first. Its rounded corners show whatever is behind them.
- **The taskbar and other tool windows cannot be clicked.** Drag over them instead.
- **Real key presses and real screens are not in the automated tests.** The hook's decision, the overlay and the review banner are tested in-process with a made-up shot, so the tests never press keys or record the screen.
