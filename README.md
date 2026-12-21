# Password Breach Checker

Check whether a password has appeared in a known data breach **without ever sending the password anywhere**.

This is Project 1 of a five-part defensive cybersecurity portfolio. It comes in two versions:

- **Command line (Python):** no dependencies beyond the standard library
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

The tool also scores **password strength** and explains *why* a password is weak: too short, common words, keyboard
sequences, repeated characters or years.

## Try it yourself

### Requirements

- Python 3.9 or newer ([download](https://www.python.org/downloads/)), for the command-line version
- Any modern browser, for the web version
- Internet access to `api.pwnedpasswords.com` (free, no API key needed)

### 1. Get the code

```bash
git clone https://github.com/<your-username>/password-breach-checker.git
cd password-breach-checker
```

Or download the ZIP from GitHub and unzip it.

### 2. Run the command-line version

```bash
python -m checker
```

Type a password at the prompt. Input is hidden, and nothing is saved or logged.

```text
Password to check (input hidden):
BREACHED: seen 10,434,004 times in known data breaches. Do not use it.

Strength: Very weak (0/4, ~20 bits)
  - Shorter than 12 characters
  - Contains a very common password word
Tips:
  * Add a few more characters or words
  ...
```

Useful options:

| Option | What it does |
| --- | --- |
| `--explain` | Shows the full hash, the 5 characters sent and the part kept local |
| `--offline` | Skips the breach lookup and runs only the strength check |

Exit codes: `0` not breached, `1` breached, `2` no input, `3` API unreachable. That makes the tool usable in scripts.

### 3. Run the web version

Open `web/index.html` in your browser by double-clicking it. Or serve it locally:

```bash
python -m http.server 8000 --directory web
# then visit http://localhost:8000
```

To publish it for free, enable **GitHub Pages** on your repo (Settings → Pages) and point it at the `web` folder.

### 4. Run the tests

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
│   ├── cli.py         # command-line interface
│   └── __main__.py    # enables `python -m checker`
├── web/
│   └── index.html     # browser version (Web Crypto API)
├── tests/
│   └── test_core.py   # offline unit tests
└── docs/
    ├── BUILD_LOG.md   # step-by-step build notes
    └── linkedin-post.md
```

## Ideas to extend it

- Check a whole file of passwords, such as an exported password manager vault. Keep this local only.
- Swap the simple strength scorer for [zxcvbn](https://github.com/dropbox/zxcvbn), which knows millions of common words and names
- Add a browser extension that warns on sign-up forms
- Cache range responses to cut down on repeat lookups

## Limitations

- The strength score is a rough entropy estimate meant for learning. It can rate passwords like `Tr0ub4dor&3` higher
  than real attackers would. Use a password manager to generate passwords.
- "Not found in breaches" doesn't mean a password is safe. It only means it isn't in this dataset.

## Responsible use

Only check passwords that are your own, or that you have permission to test. Don't paste other people's passwords into
any tool, this one included.

## Credits

Breach data: [Pwned Passwords](https://haveibeenpwned.com/Passwords) by Troy Hunt (CC BY 4.0).

## License

MIT
