# Password Breach Checker

[![tests](https://github.com/brayarn/password-breach-checker/actions/workflows/tests.yml/badge.svg)](https://github.com/brayarn/password-breach-checker/actions/workflows/tests.yml)

**[Try it live in your browser](https://brayarn.github.io/password-breach-checker/web/)**. Nothing to install.

Check whether a password has appeared in a known data breach **without ever sending the password anywhere**.

This is Project 1 of a five-part defensive cybersecurity portfolio. It comes in two versions:

- **Command line (Python):** runs on the standard library alone; install `zxcvbn` for better strength estimates
- **Web page:** one HTML file; the hashing runs in your browser

## How it works: k-anonymity

Sending a password to a website to "check if it's safe" would defeat the point. Instead, this tool uses the
[Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords), which is built around a privacy trick called k-anonymity:

```mermaid
sequenceDiagram
    participant You as Your machine
    participant API as Pwned Passwords API
    You->>You: SHA-1("password") = 5BAA61E4C9B93F3F...
    You->>API: GET /range/5BAA6  (first 5 characters only)
    API-->>You: Hundreds of hash suffixes that start with 5BAA6, with counts
    You->>You: Look for our suffix 1E4C9B93F3F... in the list locally
    Note over You: Found → breached (and how many times)
```

1. The password is hashed with SHA-1 **on your machine**.
2. Only the first **5 hex characters** of the hash are sent. Hundreds of different breached passwords share any
   given prefix, so the API can't tell which one you're checking.
3. The API returns every hash suffix that matches the prefix, with how many times each was seen.
4. Your machine looks for its own suffix in that list.
5. The `Add-Padding: true` header makes the API add fake entries, so even the size of the response gives nothing away.

The web version proves this as it happens: open **Show the actual network request** under any result to see the exact URL
that was sent, the response size, and how many entries were real or padding.

The tool also estimates **password strength** with [zxcvbn](https://github.com/dropbox/zxcvbn), Dropbox's open-source
estimator. It matches passwords against large lists of common passwords, names and words, then estimates how long
each kind of attack would take:

| Attack scenario | `Tr0ub4dor&3` |
| --- | --- |
| Guessing on a login page with rate limits | centuries |
| Stolen database, slow hash (bcrypt) | 4 months |
| Stolen database, fast hash, GPU rig | 10 seconds |

The same password can be "uncrackable" or "gone in seconds" depending on how the website stored it. If zxcvbn
isn't installed, the tool falls back to a simple built-in scorer.

And when a password fails, the tool can **generate a strong replacement**. It makes passphrases from the
[EFF's word list](https://www.eff.org/dice) (like `Glisten3-Canon-Purple-Oaf-Stucco`) or random passwords. Both
use cryptographically secure randomness.

## Browser extension

The extension warns you **while you sign up or log in** if the password you typed has been in a breach:

> **This password has appeared in data breaches** (10,434,004 times). Attackers try these first. Please choose a
> different one.

**How it protects your privacy:**

1. When you leave a password field, the extension hashes the password *inside the page*
2. Only the first 5 characters of the hash are passed to the extension's background worker, which calls the API
3. The match happens back in the page, so the password and full hash never leave it

| Design choice | Why |
| --- | --- |
| Only network access: `api.pwnedpasswords.com` | It physically can't send data anywhere else |
| No extra permissions (no storage, tabs, history) | It can't record or read anything else |
| Background accepts only a 5-character prefix, only from itself | Even a bug can't pass it a password |
| Warning drawn in a closed shadow root | The website can't hide it, restyle it or read it |
| Works on fields added after the page loads | Catches modern single-page sign-up forms |

### Install it (Chrome, Edge, Brave, Opera)

1. Download this repo (Code → Download ZIP) and unzip it
2. Open `chrome://extensions` (Edge: `edge://extensions`)
3. Turn on **Developer mode** (top right)
4. Click **Load unpacked** and choose the `extension` folder

**Try it on the included demo form:** run `python -m http.server 8000 --directory examples`, open
`http://localhost:8000/signup-demo.html`, type `password` and click elsewhere. The extension works on `https://` pages
and `localhost`, but not on files opened by double-clicking.

Every push also builds a ready-to-install zip in the **Actions** tab, under the latest run → Artifacts. It isn't on
the Chrome Web Store, and Firefox isn't supported yet.

## Security of the web page

The page sets a strict **Content Security Policy**, a rule list that the browser enforces:

| Rule | What it means |
| --- | --- |
| `connect-src https://api.pwnedpasswords.com` | The page can send data to the breach API and **nowhere else** |
| `script-src 'self'`, `style-src 'self'` | Only this site's own files may run; injected inline code is refused |
| `default-src 'none'` | Anything not explicitly allowed (images, frames, fonts…) is blocked |
| `no-referrer` | The API isn't told which page the request came from |

So even if an attacker managed to inject code into the page, the browser would refuse to send your password to
their server. The tests check these rules on every push, so they can't be loosened by accident.

## Try it yourself

### Requirements

- Python 3.10 or newer ([download](https://www.python.org/downloads/)), for the command-line version
- Any modern browser, for the web version
- Internet access to `api.pwnedpasswords.com` (free, no API key needed)

### 1. Get the code

```bash
git clone https://github.com/brayarn/password-breach-checker.git
cd password-breach-checker
```

Or download the ZIP from GitHub and unzip it.

### 2. Run the command-line version

Optional but recommended, for much better strength estimates:

```bash
pip install -r requirements.txt
```

Then run it. On Windows, use `py` instead of `python`; on Mac and Linux, `python3`.

```bash
python -m checker
```

Type a password at the prompt. Input is hidden, and nothing is saved or logged.

```text
Password to check (input hidden):
BREACHED: seen 10,434,004 times in known data breaches. Do not use it.

Strength: Very weak (0/4, ~1.6 bits, via zxcvbn)
Estimated time to crack:
  Guessing on a login page with rate limits     2 minutes
  Stolen database, slow hash (bcrypt)           less than a second
  Stolen database, fast hash, GPU rig           less than a second
  - This is a top-10 common password.
```

Useful options:

| Option | What it does |
| --- | --- |
| `--generate` | Makes a strong passphrase, such as `Glance-Coronary-Strict-Glisten3-Canon` (~70 bits) |
| `--generate password` | Makes a 20-character random password instead (~120 bits) |
| `--words N`, `--length N`, `--count N`, `--no-symbols` | Adjust what `--generate` makes |
| `--explain` | Shows the full hash, the 5 characters sent and the part kept local |
| `--offline` | Skips the breach lookup and runs only the strength check |
| `--bulk FILE.csv` | Audits a whole password-manager export (see below) |
| `--report OUT.csv` | With `--bulk`, also saves the results to a spreadsheet. It contains no passwords |
| `--db PATH` | Checks against a downloaded breach list instead of the API. Fully offline (see below) |

Exit codes: `0` not breached, `1` breached, `2` no input, `3` API unreachable. That makes the tool usable in scripts.

### Fully offline mode (optional, advanced)

For maximum privacy, or for checking passwords on a machine with no internet, download the whole Pwned Passwords
list once with the official [downloader](https://github.com/HaveIBeenPwned/PwnedPasswordsDownloader). It needs the
.NET SDK, and the download is many gigabytes, so check your disk space first.

```bash
dotnet tool install --global haveibeenpwned-downloader
haveibeenpwned-downloader pwnedpasswords          # one big sorted file: pwnedpasswords.txt
python -m checker --db pwnedpasswords.txt
```

A folder of per-prefix files (`haveibeenpwned-downloader hashes -s false`) works too: `--db hashes`.

In offline mode nothing at all leaves your machine, not even the 5-character prefix. The big file is far too large
to load into memory, so the tool **binary-searches it on disk**: it jumps to the middle, reads one line, and halves
the search area each time. That takes about 36 jumps even for tens of gigabytes. In testing on a 10-million-line
file (458 MB), each lookup took under a millisecond.

### Audit a whole password manager

Export your passwords to CSV from your password manager or browser, then run:

```bash
python -m checker --bulk export.csv --report results.csv
```

```text
SITE                  USERNAME           PROBLEMS
Example Bank          alex               breached (900x), reused on 2 entries, weak (fair)
Example Forum         alex_99            breached (1,500,000x), weak (very weak)

6 entries: 4 breached, 2 reused, 4 weak, 2 fine.
```

- **It reads exports from** Chrome, Edge, Firefox, Bitwarden, 1Password, LastPass, KeePass/KeePassXC, Proton Pass
  and others. It finds the right columns automatically.
- **It finds reused passwords,** which one-at-a-time checks can't see.
- **Passwords are never shown or saved.** The screen and the report identify entries by site and username only.
- **Each unique password is checked once,** at most about 10 requests a second. Add `--db` to run it fully offline.
- Try it safely with the included fake data: `python -m checker --bulk examples/sample-export.csv`

> **Delete the export when you're done.** It holds all your passwords unencrypted. Empty the trash too.

### Caching

Checking the same password twice, or two passwords that share a prefix, only calls the API once. Answers are reused
for 5 minutes. In the web version, the network view shows "Nothing: reused the answer" when that happens.
The cache lives **in memory only**: a cache saved to disk would leave a record of which prefixes you checked. It
disappears when the program exits or the tab closes.

### 3. Run the web version

Open `web/index.html` in your browser by double-clicking it. Or serve it locally:

```bash
python -m http.server 8000 --directory web
# then visit http://localhost:8000
```

To publish it for free, enable **GitHub Pages** on your repo (Settings → Pages → Deploy from a branch → `main` / `(root)`). After a minute or two it's live at `https://<your-username>.github.io/password-breach-checker/`. The `index.html` at the top of the repo forwards visitors to `web/`.

### 4. Run the tests

Every push to GitHub runs the full test suite automatically with GitHub Actions, on Python 3.10–3.14 across
Linux, Windows and macOS. It also tests the zero-dependency fallback and checks the web page's JavaScript. The badge at
the top shows the latest result. To run the tests yourself:

The tests run fully offline. The API is replaced with a fake, and one test proves that only the 5-character prefix is sent.

```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

## Project structure

```text
password-breach-checker/
├── checker/
│   ├── core.py        # hashing, API lookup, strength analysis
│   ├── generator.py   # secure passphrase and password generator
│   ├── offline.py     # fully offline lookups (binary search on disk)
│   ├── bulk.py        # password-manager audit (breaches, reuse, weakness)
│   ├── data/          # EFF large wordlist (7,776 words)
│   ├── cli.py         # command-line interface
│   └── __main__.py    # enables `python -m checker`
├── web/
│   ├── index.html     # browser version, with its security policy
│   ├── app.js         # page logic (Web Crypto API)
│   ├── style.css
│   └── vendor/        # zxcvbn.js and the EFF wordlist, bundled so no third-party CDN code runs
├── extension/
│   ├── manifest.json  # permissions: only the breach API
│   ├── content.js     # hashes in the page, sends only the prefix
│   ├── background.js  # the only part that uses the network
│   └── icons/
├── examples/
│   └── sample-export.csv  # fake passwords for trying --bulk safely
├── tests/
│   ├── test_core.py       # offline unit tests
│   ├── test_generator.py  # generator rules and randomness checks
│   ├── test_offline.py    # offline lookups on generated data
│   ├── test_extension.py  # keeps the extension's permissions and data flow minimal
│   ├── test_bulk.py       # export formats, and that passwords never leak into output
│   └── test_web_security.py  # keeps the page's security policy strict
└── docs/
    ├── BUILD_LOG.md   # step-by-step build notes
    └── linkedin-post.md
```

## Ideas to extend it

- Cache range responses to cut down on repeat lookups

## Limitations

- Strength results are estimates. zxcvbn knows common patterns, but not everything an attacker knows about *you*
  (pet names, birthdays). Use a password manager to generate passwords.
- "Not found in breaches" doesn't mean a password is safe. It only means it isn't in this dataset.

## Responsible use

Only check passwords that are your own, or that you have permission to test. Don't paste other people's passwords into
any tool, this one included.

## Credits

Breach data: [Pwned Passwords](https://haveibeenpwned.com/Passwords) by Troy Hunt (CC BY 4.0).
Passphrase words: [EFF large wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation (CC BY 3.0 US).
Strength estimates: [zxcvbn](https://github.com/dropbox/zxcvbn) by Dan Wheeler and Dropbox (MIT, bundled in `web/vendor/`).

## License

MIT
