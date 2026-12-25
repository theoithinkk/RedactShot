# RedactShot

RedactShot is a Windows screenshot tool that finds credentials and personal data in a capture with on-device OCR, and covers them before the image is copied or saved.

I built it because I document my work in the AWS root console, and one missed access key, account ID or root email in a screenshot is a leak.

![The review window: a fake AWS credentials page with 11 values covered, and the Fill, Clear all, Text, Save as, Save and Copy controls](docs/review-window.png)

- **Finds secrets for you.** AWS keys, account IDs and ARNs, GitHub, Slack, Google and Azure tokens, private keys, card numbers, emails, phone numbers and public IPs.
- **Runs on the device.** It uses the OCR engine built into Windows. The app has no network code, and the unredacted capture is never written to disk.
- **You review before anything leaves.** Each box says why it is there. Click to turn one off, drag to add one.
- **Covers text and QR codes too.** Text copied out of a shot hides what the image hides, and a QR code that holds an MFA seed is covered.
- **Says when a check failed.** If OCR or the QR check breaks, a red banner tells you.
- **Small.** One 5.7 MB program written in Rust, [moved over from Python](#from-python-to-rust).
- **Measured, with the misses listed.** See [measured results](#measured-results) and [known misses](#known-misses). OCR is not perfect, so look at the image before you share it.

**Contents:** [Demo](#demo) · [Quick start](#quick-start) · [Using it](#using-it) · [What it detects](#what-it-detects) · [Text view](#text-view) · [QR codes](#qr-codes) · [How it works](#how-it-works) · [Threat model](#threat-model) · [Measured results](#measured-results) · [From Python to Rust](#from-python-to-rust) · [Design decisions](#design-decisions) · [Limitations](#limitations) · [Roadmap](#roadmap) · [Tests](#tests) · [Project layout](#project-layout)

## Demo

This is a fake "My security credentials" page, rendered in Edge and filled with example values. I drag over the page, the review window at the top of this README opens, and I choose how the boxes are filled.

| Before | After, with Match background |
| --- | --- |
| ![Before: account ID, root email, canonical user ID, MFA ARN, access key, secret key, session token and public IP are all readable](docs/before.png) | ![After: the same page with the sensitive values gone and the fill blended into the page](docs/after-match.png) |

With Match background, each box takes the colour around it. The page looks clean and the box still holds nothing of the original text. The same shot with the Black fill is in [docs/after-black.png](docs/after-black.png).

| Covered here | Why |
| --- | --- |
| Account ID, root email, MFA ARN, access key ID | Each has a recognisable pattern |
| Canonical user ID, secret key, session token | They look random, and they sit under a known field label |
| Account name, top right | It is in my terms list. No pattern could find it |
| Public IP, and the rest of that line | The address matches the public IP rule. The "Public IPv4" label rule then covers everything after the label, so the private address and the VPC range on that line are covered too |

The last row is an over-redaction, and one click turns the box off. Private addresses that are not beside that label stay readable. Headings, buttons, dates, the region, the instance ID and the policy name stay readable here.

## Quick start

**You need:** 64-bit Windows with an OCR language installed (I built and tested it on Windows 11), [Rust](https://rustup.rs), and the [Visual Studio Build Tools](https://aka.ms/buildtools) with "Desktop development with C++". RedactShot itself needs no admin rights.

```powershell
git clone https://github.com/theoithinkk/RedactShot.git
cd RedactShot
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The installer builds one program file and copies it to `%LOCALAPPDATA%\Programs\RedactShot`. That file needs nothing else installed, so once it is built the build tools are only needed for updates. It adds a Startup shortcut, so RedactShot starts at every login, and then starts it. From then on Ctrl+Shift+S, Win+Shift+S and PrintScreen open RedactShot instead of Edge's web capture or Snipping Tool.

**Then add your own terms.** Some identifiers have no pattern, such as an account name. List them, one per line:

```powershell
notepad "$env:APPDATA\RedactShot\terms.txt"
```

Put your account ID, root email and account name there. Never put passwords or secret keys in it, because it is a plain text file. Lines that start with `#` are comments. The file is read again at every capture, so changes apply without a restart.

| I want to | Command |
| --- | --- |
| Update after pulling changes | `powershell -ExecutionPolicy Bypass -File .\install.ps1` |
| Take only Ctrl+Shift+S, and leave Win+Shift+S and PrintScreen to Windows | `powershell -ExecutionPolicy Bypass -File .\install.ps1 -KeepOsShortcuts` |
| Stop it and remove it from Startup | `powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall` |

Updating restarts RedactShot with the new code, and also replaces the earlier Python version if that is what is running. Pass `-KeepOsShortcuts` again when you update, because the installer does not remember it. Uninstalling gives Windows its shortcuts back and keeps your terms and settings. To remove those too, delete the `%APPDATA%\RedactShot` folder and this one.

### Where files are kept

| What | Where |
| --- | --- |
| Terms list | `%APPDATA%\RedactShot\terms.txt`, created with instructions on the first run |
| Settings (fill colour and last save folder) | `%APPDATA%\RedactShot\settings.json` |
| Error log, created on the first error | `%APPDATA%\RedactShot\error.log`. It holds error messages, and only the place in the code if something crashed. RedactShot never logs the captured image, the OCR text or the content of a QR code |
| Saved screenshots | `~\Pictures\RedactShot`, until you pick another folder with Save as... |
| The program | `%LOCALAPPDATA%\Programs\RedactShot\redactshot.exe` |
| Startup shortcut | `RedactShot.lnk` in your Startup folder |

## Using it

![The capture overlay: a dimmed made-up desktop with the hint at the top and a blue outline around the window under the cursor](docs/capture-overlay.png)

The overlay is a frozen, dimmed copy of the screen. The blue outline shows which window a click would capture. The hint at the top is never part of the shot.

**Anywhere in Windows**

| Key | Effect |
| --- | --- |
| Ctrl+Shift+S, Win+Shift+S or PrintScreen | Open the capture overlay |
| Shift+PrintScreen | Capture the last region again and go straight to the review window. The overlay opens instead if there is no last region or its monitor is gone |

With `-KeepOsShortcuts`, only Ctrl+Shift+S works here.

**In the overlay**

| Key or action | Effect |
| --- | --- |
| Drag | Capture a region |
| Click | Capture the outlined window. A click where there is no window cancels |
| F | Capture the whole monitor under the cursor |
| R | Capture the last region again. This also works with `-KeepOsShortcuts` |
| Esc or right-click | Cancel |

**In the review window**

| Key or action | Effect |
| --- | --- |
| Hover over a box | The status bar says why it was covered |
| Click a box | Turn it off (dashed red outline) or back on |
| Drag on the image | Add your own box |
| Fill | Choose Black, Match background, Pick from image (an eyedropper) or a custom colour. It is remembered |
| Clear all / Restore all | Turn every box off, or all of them back on |
| Text | Open the [Text view](#text-view) |
| Copy, Enter or Ctrl+C | Copy the redacted image and close |
| Save or Ctrl+S | Save a PNG to the current save folder and close |
| Save as... | Choose the folder and name. The folder is remembered |
| Esc | Close without exporting, or leave the eyedropper |

The image looks exactly as it will be exported, except for the thin blue outline around each box. That is only there so you can still see boxes that blend in. Copy, Save and Text stay disabled until the scan is finished.

## What it detects

| Type | How it is recognised |
| --- | --- |
| AWS access key IDs | AKIA, ASIA and the other AWS ID prefixes. Allows for OCR getting the length or an I/l wrong |
| AWS account IDs | 12 digits, also in 4-4-4 groups, split over several OCR words, or with digits read as letters (O, I, l, S, B) |
| ARNs | The `arn:aws` start, then everything until the colons stop, plus the words after it that OCR broke off |
| Secret keys, session tokens, canonical user IDs, MFA seeds | A word of 16 or more characters that looks random and is not a path, an ordinary word or a policy name. Also as the value in `KEY=value` or `"key":"value"` with no spaces |
| Key fingerprints | Eight or more hex pairs joined by colons |
| GitHub tokens | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` and `github_pat_`, then the rest of the token |
| Slack tokens and webhooks | `xoxb-` and the other `xox` types, `xapp-`, `xwfp-` and `hooks.slack.com` links |
| Google credentials | `AIza` and `AQ.Ab` API keys, `GOCSPX-` client secrets, `ya29.` access tokens |
| Azure credentials | `AccountKey=`, `SharedAccessKey=`, `sig=` signatures and client secrets |
| JSON web tokens | The `eyJ` start, then the rest of the token, also over several lines |
| Private keys | The whole block from the BEGIN line to the END line, as one box |
| Payment card numbers | A known issuer prefix and length, plus the Luhn check digit or the printed grouping of a card |
| Email addresses | The address pattern |
| Phone numbers | International numbers that start with `+`, and US formats such as `(206) 555-0100` and `206-555-0100` |
| Public IPv4 addresses | Public ranges only, so private VPC addresses stay readable |
| Values of known fields | The value beside or below a label such as "Secret access key", "Account name" or "Public IPv4", and the same value anywhere else in the shot |
| Your terms | `terms.txt`, ignoring case, spaces and punctuation, and allowing small OCR mistakes |
| QR codes | The decoded content, checked with these rules and a few more. See [QR codes](#qr-codes) |

It does not look for passwords, names, addresses or ID numbers. Those are on the [roadmap](#roadmap), and until then `terms.txt` or a box you draw covers them.

## Text view

![The Text view: the text of the demo page, with every sensitive value shown as a redacted marker, and a Copy all button](docs/text-view.png)

Copying text out of a screenshot is a second way to leak it, so the Text button shows the OCR text with the same redactions as the image. Covered words become `[redacted]`. A run of them becomes a single `[redacted]`, so the text does not give away how many words or characters were hidden. If you turn a box off, its text appears.

You can select a part and press Ctrl+C, or use Copy all. Both stay out of clipboard history. The text is raw OCR, so small mistakes are normal, like the `(I )` for `(1)` above.

## QR codes

![Three QR codes in the review window: an ordinary link stays visible, a code with an MFA seed is covered, and a damaged code is covered with a red banner above](docs/qr-codes.png)

An MFA setup page shows its seed as a QR code, so blacking out the letters and leaving the code would still leak it. RedactShot decodes every code in the shot on the device.

- **An ordinary link** stays visible, and its address is added to the Text view as a line of its own.
- **A sensitive code** is covered whole, because error correction lets a partly covered code still scan. This covers MFA seeds (`otpauth://`), Wi-Fi passwords, named passwords and tokens such as `?token=...`, your terms, and everything in the table above.
- **A code it can locate but not read** is covered too, and a red banner says so.

The content of a code is untrusted. RedactShot never opens or fetches a link and never logs it. It removes control, zero-width and right-to-left override characters before showing one, so hidden characters cannot disguise the address. It does not flag lookalike letters, such as a Cyrillic a.

## How it works

```mermaid
flowchart TD
    A["Shortcut pressed"] --> B["Grab the whole screen into memory"]
    B --> C["Overlay: drag, click a window, F or R"]
    B -->|"Shift+PrintScreen"| D
    C --> D["Crop, in memory only"]
    D --> E["Windows OCR, four passes at once"]
    D --> F["QR decoder"]
    E --> G["Join broken rows, fill gaps, read skipped text again"]
    G --> H["Detection rules and terms.txt"]
    F --> H
    H --> I["Review window: toggle, add boxes, choose a fill"]
    I --> J["Draw solid boxes on a copy"]
    I --> K["Text view with the same words hidden"]
    J --> L["Clipboard, kept out of history and cloud sync"]
    J --> M["PNG without metadata"]
    K --> L
```

1. **Capture.** The screen is grabbed into memory before any RedactShot window opens, and the crop comes from that frozen grab.
2. **OCR.** Windows OCR reads the crop at four sizes at the same time, because each pass makes different mistakes. The readings are repaired and used to fill each other's gaps.
3. **Detection.** The rules are a pure function from words and positions to boxes, so they can be tested without OCR.
4. **Review.** Nothing can be exported until the scan is finished and you press Copy or Save.
5. **Export.** Solid boxes are drawn onto a copy, and only that copy leaves the app.

<details>
<summary><b>The same steps in more detail</b></summary>

- **Shortcuts.** A background thread registers Ctrl+Shift+S with `RegisterHotKey` and installs a `WH_KEYBOARD_LL` keyboard hook for Win+Shift+S and PrintScreen. The hook swallows those keys so Snipping Tool never opens, and taps an unused key (VK 0xE8) so releasing Win does not open Start. The thread only posts events to the window thread, which sleeps until one arrives.
- **Windows to click.** The window list is read before the overlay opens (`EnumWindows`, topmost first), with the bounds Windows actually draws (`DWMWA_EXTENDED_FRAME_BOUNDS`), so the invisible resize border is not in the shot. Minimised and cloaked windows, tool windows, click-through overlays and the desktop are skipped.
- **OCR passes.** `Windows.Media.Ocr` runs on the crop upscaled 1.5x, 2x, 3x and 3.5x with two resampling filters. Word boxes are mapped back to crop pixels.
- **Repair.** Pieces of one row that the engine returned as separate lines are joined, and words it skipped are filled in from the other passes. Rows of ink that no pass covered are cut into pieces of about a dozen letters and read once more.
- **Tokens.** The rule finds the prefix, then follows the rest of the token through the words OCR split it into and the lines it wraps onto. Long words that mix upper case, lower case and digits at random are covered as well, for tokens whose prefix OCR lost.
- **Box edges.** Each box is widened to the right until the printed word ends in the pixels, in case OCR read only its start.
- **QR codes.** `zxing-cpp` decodes the codes. The rules run on the decoded text, and also on a URL-decoded copy of it, so a token inside an encoded link is found.
- **Text.** The pass that read the most characters is kept for the Text view. A word is hidden when its centre is inside a box that is on.
- **Export.** The clipboard copy is a CF_DIB bitmap. The PNG carries no text, EXIF or colour profile.

</details>

## Threat model

**What it protects against:** publishing credentials or personal data by accident in a documentation screenshot. That means the keys, account IDs, ARNs, emails, public IPs and phone numbers you did not notice in the frame, whether the image goes to a blog, GitHub, a ticket or a chat.

**What it does not protect against:**

- **OCR misses.** Text that OCR cannot read is not detected: very small or stylised fonts, text inside images or icons, text over busy backgrounds, and lines the engine skips. The review step exists because of this.
- **Values with no pattern and no label,** such as a plain password, unless they are in `terms.txt`.
- **An attacker on the machine.** The unredacted capture is in process memory, and memory can reach the pagefile or a crash dump.
- **What is visible on your screen** while you take the shot.
- **A bad dependency.** `Cargo.lock` pins every package to an exact version and checksum, so a package cannot change after I chose it. It does not prove that the version I chose was good.

## Measured results

RedactShot started as a Python program and [is now written in Rust](#from-python-to-rust). The tables below were measured with the Python version. The Rust version gives the same boxes, text and warnings on all 455 screens I compared, which include every screen behind the two detection tables. Speed and memory are [compared below](#speed-and-memory).

All of these are rendered test screens with made-up secrets at known positions, so read them as before and after, not as a promise for every real page. In both rounds I tuned on one part and kept the held-out part, which the tables show, to check the result.

**OCR repair.** 256 screens: console pages, terminal text, grey-on-grey text, crops drawn tightly around one value, and dense full-screen tables. I tuned on 104 and held out 152, with 4,486 planted secrets.

| On the 152 held-out screens | Three passes, no repair | Four passes with repair |
| --- | --- | --- |
| Secrets not fully covered | 432 | 29 |
| Boxes on harmless text only | 1 | 2 |
| Characters right in the Text view, two groups | 87.9% and 92.1% | 90.8% and 93.9% |

Of the 29 misses, 16 were in small dense tables and 11 in terminal text.

**Tokens and private keys.** 186 screens with token lists, wrapped terminal output and private keys, in seven fonts. I tuned on 93 and held out 93, with other values and font sizes. A secret here is one printed line, so a private key counts once per line.

| On the 93 held-out screens | Before the token rules | With them |
| --- | --- | --- |
| Secret lines not fully covered, of 1,431 | 592 | 106 |
| More than a fifth of it still readable | 564 | 57 |
| Boxes on ordinary prose or dates | 0 | 0 |

Most of what is left is Courier New at small sizes, or a token whose first or last few characters stick out of the box.

### Speed and memory

The same images on the same laptop, one program at a time. Speed is the median of repeated scans (15 in Python, 30 in Rust), and two rounds agreed to within 0.01 s.

| | Python version | Rust version |
| --- | --- | --- |
| Scan of a 980x420 page | 0.31 s | 0.13 s |
| Scan of the 1100x790 demo page | 0.71 s | 0.31 s |
| Scan of a dense 1900x1000 table | 1.8 s | 0.93 s |

- **Memory:** the Rust version needs about 2 MB of private memory before the first capture. Windows keeps parts of its OCR engine loaded after that, so it was at about 35 MB after 90 scans, 30 of them of the dense table. The Python version sat at about 38 MB.
- **Size:** one file of 5.7 MB. The Python version needs Python and a 63 MB `.venv`.
- **Idle:** nothing runs on a timer. The Python version checked for a key 20 times a second.

A busy or battery-powered laptop is slower. With other programs running, I have seen the Python version take over 6 s for the demo page.

<details>
<summary><b>More measurements: what made the difference, what I dropped, and false alarms</b></summary>

What made the difference in the OCR repair:

- **Broken rows.** In dense tables the engine often returns `1414-` and `3251-7158` as separate lines, and no rule matches half an account ID. Joining the row fixes it.
- **Values cut short.** The engine can read `arn:aws:iam.` and drop the account ID after it, in every pass. The box now follows the ink to the end of the word.
- **Tight crops.** The engine reads little or nothing in an image one line high, so small crops get a 12-pixel margin.
- **Two resampling filters.** They fail on different text, so mixing them costs nothing extra.

Tried and dropped, because the numbers did not support them: inverting dark themes (the engine reads both the same), greyscale and autocontrast, a margin on every crop, voting between passes on each word (0.2 points of text accuracy), and guessing word spacing for terminal fonts (it broke normal text).

**Reading skipped text again.** The extra pass only runs when a row of ink is left over, which was on 41 of the 256 ordinary screens. It adds 0.01 s on average and up to 0.3 s.

**Token rules on ordinary screens.** On the same 256 screens they added no box on harmless text (2 before, 2 after), and missed values went from 31 to 26 of 6,892.

**Keys written as `AWS_SECRET_ACCESS_KEY=<key>`.** With no space, OCR returns the name and the key as one word, and the first rules missed 147 of 5,000 random keys in that form, even with perfect text. Now they miss none. On 60 such lines in three fonts, read with the real OCR, the lines not fully covered went from 4 to 0. The change added no box on the 256 ordinary screens.

**QR codes that cannot be read.** The check gave no false alarm on 256 ordinary screens and 100 screens of random icons. On nine screens of nothing but tightly packed ticked checkboxes there was one.

**An earlier check in a real browser.** I made it before the changes above, on a fake credentials page rendered by headless Edge at 100% and 125% scaling, light and dark. It covered every planted value. The one over-redaction was the "Public IPv4" label rule, which covered the rest of that line, as in the [demo](#demo).

</details>

## From Python to Rust

The first version was a single Python file with a Tk window. It worked. But a screenshot tool runs all day, and that one needed Python, a 63 MB `.venv` and about 38 MB of memory to wait for a key press. I moved it to Rust to get one small program with the same behaviour.

The risk in rewriting a security tool is a rule that quietly stops matching. So I did not write new rules, and used the Python version as the answer key:

1. **Fix first, then port.** Writing this README turned up missed keys in the form `AWS_SECRET_ACCESS_KEY=<key>`. I fixed that in Python before relying on it as the reference.
2. **Keep the engines, replace the rest.** Both versions use the OCR built into Windows and the zxing-cpp QR decoder, so a difference points at my code and not at the engine.
3. **Compare the output, not the code.** Both versions scanned the same 455 rendered screens and had to give the same boxes, text and warnings. They did, on all of them.
4. **Check failures against the reference.** Two of the new end-to-end tests failed at first. The Python version gave identical boxes on those images, so the cause was text the OCR misreads and not the port. I changed the font sizes in the tests and raised the limit for missed tokens from 4 to 5 of 116. What the OCR misread is listed under [known misses](#known-misses).
5. **Switch last.** The installer builds first and only then stops the old copy, so a failed build leaves the working one running.

| Part | Python version | Rust version |
| --- | --- | --- |
| Windows and drawing | Tk and Pillow | Win32 and GDI, called directly |
| Detection rules | `re` | `fancy-regex`, because the rules need lookaround |
| Windows APIs | `pywin32`, `winrt` and `ctypes` | the `windows` crate |
| What you install | Python and a `.venv` | one 5.7 MB exe |

Scans take about half the time or less, and it waits with about 2 MB of private memory. After many scans the memory use is close to the Python version's, because most of it belongs to the Windows OCR engine. The numbers are under [speed and memory](#speed-and-memory).

The Python version is still here as [`redactshot.py`](redactshot.py) for reference, with its own tests.

## Design decisions

- **Rust and plain Windows calls.** It runs all day, so it should cost almost nothing while idle. The windows are drawn with the Windows API directly instead of a browser engine or a UI toolkit, and the program sleeps until a key or a finished scan wakes it.
- **A crash fails closed.** If a check breaks in the middle, the scan reports it as failed and the red banner shows. The crash report holds the place in the code and never the message, because the message could quote text from your screen.
- **On-device OCR.** Sending an unredacted root-console screenshot to a cloud OCR API would itself be the leak. Windows ships an offline engine, so nothing leaves the machine.
- **Solid boxes, never blur or pixelation.** Pixelated text can be reconstructed, and the Depix tool does it for mosaicked passwords. A solid fill carries no information.
- **Match background instead of blur.** Each box takes the median colour of a thin ring just outside it. It blends in like a blur would, and because only pixels outside the box are sampled, the colour says nothing about what was underneath.
- **The original never touches disk.** The grab and the crop exist only in memory. They are never written to a temp file or the clipboard, and RedactShot lets go of them when the review closes.
- **The scan must finish before export.** Copy and Save are disabled while it says "Scanning...", so a quick Enter cannot export an unredacted image.
- **A failed check is never silent.** OCR and QR decoding fail separately, so when one breaks the other still protects what it can, and the banner says what was not checked. You can still draw boxes and export.
- **Clipboard history opt-out.** Copies are marked to stay out of Win+V and cloud sync. If a redaction was missed, the image at least does not linger or reach other devices.
- **Terms file outside the repo.** Your real account ID and email have to be written down somewhere, and `%APPDATA%` cannot be committed by accident.
- **Too much rather than too little.** Boxes cover whole OCR words, and a token rule takes what it needs to reach the usual length. A box that is slightly too big is better than half a key.

<details>
<summary><b>More decisions: labels, tokens, cards, QR codes and capture</b></summary>

**Detection**

- **Whole-word redaction.** Slicing inside a word depends on per-character positions, which OCR does not report reliably.
- **Follow the token, not a regex for the whole of it.** OCR splits a 40-character token into words, drops its underscores and swaps I, l and 1, so an exact pattern misses it. I checked the formats against vendor documentation and the public gitleaks rules. GitHub's 2026 installation tokens, for example, contain a JSON web token and are about 520 characters long instead of 40.
- **Read again what the engine skipped.** Windows OCR drops words it does not believe in, and a long random token is the least believable word there is. On the token test screens it often returned nothing at all for a line with a `ghp_` token, in all four passes, and no rule can match text that was never read. Short pieces of the same line do get read.
- **A private key is one box.** The lines between BEGIN and END are covered whatever they look like, including any the engine did not read. If END is outside the crop, the box ends at the last line that looks like key material. Public keys and certificates stay visible.
- **Card numbers: Luhn or grouping.** The Luhn check digit removes nine out of ten random numbers, but one digit misread by OCR also makes a real card fail it. So a bare run of digits must pass, while a number printed in a card's own groups (4-4-4-4 or 4-6-5) with an issuer prefix is covered even if it fails. The cost is that a row like `4100 2048 1024 4096` is covered too.
- **Specific labels only.** "Secret access key" is a label, but "access key" and "password" are not, because those words appear on buttons such as "Create access key".
- **Labels must look like field labels.** A label counts only near the start of its line or cell, and not at the end of a sentence. The first real IAM screenshot blacked out a help sentence because it contained "MFA device.", and now prose like that stays readable.
- **What a label reveals is redacted everywhere.** The first real screenshot caught the account name under "Account name" but left it in the top-right account menu. Now a value found under a label is covered wherever else it appears in the shot.
- **Split ARNs are covered to the end of their cell.** ARNs never contain spaces, so words after one in the same cell are an ARN that OCR broke apart. They get their own box, so they can be turned off separately.

**QR codes**

- **An unreadable code is covered, not trusted.** The decoder can report codes it located but could not decode. On ordinary screens it also reports table text and icons, so a location only counts if it is an upright square of at least 30 pixels with dark and light in nearly every part.
- **zxing-cpp.** It works offline and is built into the program, so there is no extra file to install or swap out.

**Capture**

- **Global hotkey plus low-level hook.** A registered hotkey is delivered before any app sees the keys, so it beats Edge's own Ctrl+Shift+S web capture. Registering it also serves as the single-instance check. The hook is reinstalled after every capture, because Windows silently removes a low-level hook that once responds too slowly.
- **Repeat stores coordinates, not pixels.** The last region is four numbers in memory and is forgotten when RedactShot exits. It is cut to the screen as it is now, because a monitor may have been unplugged.
- **Clicking a window crops the frozen shot.** It does not ask the window to draw itself, so you get exactly what was on screen, including anything on top of the window. That also means there is only one capture path.
- **Per-monitor DPI awareness.** It is set before any window exists, so screen, window and image coordinates are all physical pixels and the selection matches the crop.

</details>

## Limitations

### Known misses

Check for these yourself before you share an image.

**Text and tokens**

- Text the OCR engine skips in every pass, and text cut off at its start, because a box is only widened to the right.
- The `arn:aws:iam::` start of an ARN in some small text, when OCR misreads it. The account ID behind it is still covered, because it is found on its own.
- Passwords in plain text, and phone numbers in a local format without a `+`, such as `0917 123 4567`.
- IPv6 addresses, and an IPv4 address whose dots OCR drops when it has no "Public IPv4" label.
- An MFA seed printed in groups of four characters, or one that contains no digits.
- A value in a separate column to the right of its label (a wide gap) with no recognisable pattern. Use `terms.txt`.
- The end of some wrapped tokens. The next lines are covered if they start at the same left edge as the token or its line and look random. A last fragment of plain letters or plain digits stays readable, and so does a token that wraps right after its prefix. Values with no prefix, such as an AWS secret key, are only caught line by line.
- The first or last few characters of a token, when OCR misread them.
- A bare 16-digit card number with a digit OCR misread in every pass.
- A private key whose BEGIN and END lines are both outside the crop. Its lines are only caught where they look random.

**QR codes**

- A code the decoder can neither read nor locate stays visible, without a warning. It locates a code when the three corner squares are intact, and in tests it caught every code with 30% of its width covered in the middle. It located none that were blurred by 0.65 of a square or more, had 10% of their squares flipped, or were cut off at the left. Of codes cut off by a fifth at the right or bottom it caught a third. Such codes may still be readable with a better decoder or by hand, so cover them yourself.
- A secret in the path of a link, such as `https://example.com/reset/<token>`. Long IDs in paths are normal in form and document links, so random-looking values are only checked outside the path.

### Known false alarms

One click turns a wrong box off.

- The rest of the line after a "Public IPv4" label, and words after an ARN in a sentence, up to the next column break.
- A label at the start of a line that is really prose, such as "Account name must be unique...".
- Three groups of four digits, as in a list of years or some UUIDs, look like an account ID, and four can look like a card.
- Long hashes, commit IDs and ETags, which look like secrets. So do long tracking IDs in a QR link's query string.
- A harmless name in the same word as a secret. OCR returns a connection string as one word, so its account name is covered with the key.
- An instance ID whose hyphen OCR drops, seen in Lucida Console, and words that OCR glues into one long mixed-case word.

### Other limits

- **English OCR only.** It uses the OCR language of your Windows profile and falls back to en-US. I have not tested non-English text.
- **Mixed-DPI multi-monitor is untested.** I tested on a single 1920x1200 display at 125% scaling. Monitors to the left of or above the main one are handled in code but not tried on real hardware.
- **No tray icon.** Start and stop it from PowerShell or the Startup shortcut. I would add one if it should show that it is running.
- **Other PrintScreen shortcuts are taken too.** Alt+PrintScreen and Win+PrintScreen also open RedactShot, unless you use `-KeepOsShortcuts`.
- **A captured window includes what covers it.** Bring it to the front first. Its rounded corners show whatever is behind them.
- **The taskbar and other tool windows cannot be clicked.** Drag over them instead.

## Roadmap

It started with AWS on purpose, as one well-tested domain first. Later versions widen detection to all personal data, still on the device:

- **Other credentials:** Stripe and other vendors' tokens, and passwords shown in plain text.
- **Financial data:** IBANs and bank account numbers.
- **Government IDs:** passport numbers and national IDs, including Philippine formats (TIN, SSS, PhilHealth, UMID).
- **Names, addresses and dates of birth:** these have no fixed pattern, so they need an on-device NER model, for example Microsoft Presidio's analyzer, rather than regex.
- **Visual PII:** faces, barcodes other than QR codes, signatures.
- **Detection profiles:** choose AWS, General PII or All, so a docs screenshot is not over-redacted.

## Tests

```powershell
cargo test --locked
```

There are 71 tests, one of which only draws pictures of the windows and is skipped by default. If `cmake` is not found, run the command from a "Developer PowerShell for VS". They come in three groups:

- **Detection** ([`tests/detect.rs`](tests/detect.rs)) feeds hand-built words to the rules, including near misses that must stay readable.
- **End to end** ([`tests/end_to_end.rs`](tests/end_to_end.rs)) renders fake console pages in light and dark themes, runs the real Windows OCR, exports the image, and then checks with OCR that no secret can still be read. It first checks that OCR could read the secrets before redaction, so that finding nothing afterwards means something.
- **Windows** ([`tests/ui.rs`](tests/ui.rs)) sends mouse and key messages to the real overlay, review and Text windows, over a made-up desktop.

The tests briefly use the clipboard and put its text back. An image or files on the clipboard are lost. Real key presses and real screens are not covered, so the tests never press keys or record the screen.

## Project layout

| File | What it is |
| --- | --- |
| [`src/detect.rs`](src/detect.rs), [`src/detect/`](src/detect) | The detection rules. They are the part worth reading first |
| [`src/ocr.rs`](src/ocr.rs), [`src/qr.rs`](src/qr.rs), [`src/scan.rs`](src/scan.rs) | Reading text and QR codes, and putting one scan together |
| [`src/image.rs`](src/image.rs), [`src/export.rs`](src/export.rs) | Resizing, drawing the boxes, the clipboard and the PNG |
| [`src/config.rs`](src/config.rs) | Settings, the terms list and the error log |
| [`src/ui/`](src/ui) | Shortcuts, overlay, review window and Text view |
| [`tests/`](tests) | The tests |
| [`install.ps1`](install.ps1) | Install, update and uninstall |
| [`redactshot.py`](redactshot.py), [`test_redactshot.py`](test_redactshot.py), [`requirements.txt`](requirements.txt) | The earlier Python version and its tests, kept as the reference the Rust version was checked against |
| [`docs/`](docs) | The images in this README, all made from fake data |

| Dependency | What it is for |
| --- | --- |
| `windows` | Microsoft's Rust access to the Windows API, including `Windows.Media.Ocr`, the OCR engine built into Windows |
| `zxing-cpp` | Decoding QR codes |
| `fancy-regex` | The detection patterns |
| `png` | Writing the PNG |
| `serde_json` | The settings file |
| `unicode-general-category` | Finding hidden characters in QR codes |
