# Build log: Password Breach Checker

Step-by-step notes from building this project, written so you can follow along and build it yourself.

## Step 1: Understand the problem

Goal: tell people if their password is in a data breach without ever learning or sending the password.

Key idea: **k-anonymity**. Send only a small, shared piece of information, a 5-character hash prefix that
hundreds of passwords have in common. Then do the final match locally.

## Step 2: Hash locally

```python
import hashlib
hashlib.sha1("password".encode()).hexdigest().upper()
# '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8'
```

Split it: `5BAA6` (sent) + `1E4C9B93F...` (kept).

Note: SHA-1 is not safe for *storing* passwords, but here it is only a lookup key that matches the dataset's format.

## Step 3: Query the range API

`GET https://api.pwnedpasswords.com/range/5BAA6` with the headers:

- `User-Agent`: required by the API
- `Add-Padding: true`: hides the real response size

The response is plain text, one `SUFFIX:COUNT` per line. Padding lines have count `0`.

## Step 4: Match the suffix locally

Loop over the lines and compare suffixes. Found → return the count. Not found → `0`.

## Step 5: Strength analysis

Estimate entropy as `length × log2(character set size)`, then apply penalties for:

- common words, including "leetspeak" swaps like `p@ssw0rd`
- keyboard and alphabet sequences (`qwer`, `abcd`, `1234`)
- 3+ repeated characters
- years (`19xx`, `20xx`)

Each penalty adds a plain-English reason, so the user learns *why*.

## Step 6: Command-line interface

- `getpass` hides input and keeps it out of shell history
- `--explain` prints the hash split, which is great for demos and screenshots
- Exit codes make it usable in scripts

## Step 7: Web version

The same logic in JavaScript. `crypto.subtle.digest("SHA-1", …)` runs the hash in the browser. The API supports CORS, so
the page calls it directly with no backend.

## Step 8: Tests

The API call is passed in as a function, so tests can swap in a fake. The most important test proves that **only
the 5-character prefix is ever sent**.

## Step 9 (v0.2): Real strength estimates with zxcvbn

The homemade scorer rated `Tr0ub4dor&3` as "Good." It looks complex, but it's a dictionary word with predictable swaps.

- Swapped in **zxcvbn** (Dropbox), which matches against large lists of common passwords, names and words and
  estimates real guess counts
- It's an **optional** Python dependency: if it isn't installed, the tool falls back to the old scorer, so it still
  runs with no installs
- The web version **bundles** `zxcvbn.js` in the repo instead of loading it from a CDN. A password page shouldn't run
  code from a third-party server
- Show **crack times per attack scenario** instead of only a score

The interesting result: zxcvbn still scores `Tr0ub4dor&3` 4/4, yet estimates it falls in **10 seconds** to a GPU if
a site stored it with a fast hash, versus centuries against a rate-limited login page. Password strength depends on
how the *website* stores it, not only on the password.

## Step 10 (v0.3): A secure password generator

Telling someone a password is weak isn't much help unless you also give them a better one.

- **Passphrases** from the EFF large wordlist: 7,776 words (6^5, so you could also pick them with five dice).
  Five words plus a random digit give ~70 bits of randomness, and they're far easier to type than `HE&8i5T&=@Xb`
- **Random passwords**: 20 characters, at least one of each character type (many sites require it), with
  easy-to-confuse characters like `l`, `1`, `O` and `0` left out
- **Secure randomness only**: `secrets` in Python and `crypto.getRandomValues` in the browser, never `random` or
  `Math.random()`, whose output can be predicted once an attacker has seen enough of it
- **No modulo bias**: picking a word with `random_number % 7776` makes some words slightly more likely. The web
  version uses rejection sampling, which throws away the few random values that would cause the skew. Python's
  `secrets.choice` already does this
- **Honest entropy**: capitalizing every word adds zero randomness because it's predictable, so it isn't counted
- A test reads the generator's own source to make sure the insecure `random` module never creeps in

## Step 11 (v0.4): Show the real network request

A privacy promise is stronger when people can check it. Under each result, the web version now has
**Show the actual network request**:

- The exact URL sent (`GET …/range/2F9E5`) and the `Add-Padding` header
- What came back: size, time, and how many entries were real hash endings vs fake padding
- What was never sent: the password, and the other 35 characters of its hash
- Instructions to confirm it yourself in the browser's developer tools (Network tab)

Every number comes from the one real request, not from hard-coded text.

## Step 12 (v0.5): Automatic testing with GitHub Actions

Tests only help if they run. `.github/workflows/tests.yml` runs on every push and pull request:

- **Python 3.9 to 3.13 on Linux, plus Windows and macOS**: the README promises "works on any Python 3.9+," so CI
  checks it
- **A job with no zxcvbn installed**: proves the zero-dependency fallback really works, generator included
- **A web job**: checks the page's JavaScript for syntax errors and confirms the bundled files exist
- **`permissions: contents: read`**: the workflow gets only the access it needs. Least privilege applies to CI too,
  because a compromised workflow with write access can push code
- A **badge** at the top of the README shows the latest result

## Step 13 (v0.6): Lock the page down with a Content Security Policy

The page promises that your password goes nowhere. A **Content Security Policy (CSP)** makes the browser enforce
that promise, even if someone injects code into the page:

```
default-src 'none'; script-src 'self'; style-src 'self';
connect-src https://api.pwnedpasswords.com; img-src 'self'; base-uri 'none'; form-action 'none'
```

- Moved all JavaScript to `app.js` and all CSS to `style.css`, and removed every inline `style=""`. A strict CSP
  blocks inline code, which is how most injection attacks run
- Added `no-referrer`, so the API isn't told which page sent the request
- GitHub Pages can't set HTTP headers, so the policy goes in a `<meta>` tag. It covers everything this page needs.
  (`frame-ancestors` only works as a real header)

**Tested by attacking it** in a real browser, with simulated injected code:

| Attack | Result |
| --- | --- |
| `fetch()` the password to another website | Blocked |
| Injected `<img onerror=…>` and `<script>` | Never ran |
| Hidden image "beacon" carrying the password in its URL | Blocked; the fake attacker server received nothing |

`tests/test_web_security.py` checks the policy on every push, so it can't be weakened without a failing test.

## Step 14 (v0.7): Fully offline mode

k-anonymity still sends 5 characters. For the strictest privacy, or a machine with no internet, you can download
the whole breach list and check locally: `python -m checker --db pwnedpasswords.txt`.

**The problem:** the list is many gigabytes, too big to load into memory or scan line by line on every check.

**The solution: binary search directly on the file.** The file is sorted by hash, so:

1. Jump to the middle *byte* of the file
2. That's usually mid-line, so skip to the start of the next full line and read its hash
3. If it's smaller than ours, our hash is in the second half; otherwise the first half
4. Repeat. Each jump halves the area, so even 40 GB takes about 36 jumps (2^36 ≈ 69 billion)

Details that matter:

- **Unsorted input fails silently.** Binary search on an unsorted file just gives wrong answers, so the tool
  spot-checks 64 evenly spaced lines first and refuses to run if they're out of order
- **Messy real data:** Windows line endings, lowercase hashes and blank lines are all handled
- **Both download formats:** the single sorted file, or a folder of per-prefix range files (`-s false`)

**Tested** on generated data: all 5,000 records in a test file are found, 500 random misses are not, and the edge
cases (first line, last line, before and after every hash) pass. On a 10-million-line, 458 MB file, lookups took
about 0.05 ms each with the file cached in memory.

## Step 15 (v0.8): Caching, without leaving a trail

Checking the same password twice, or two that share a prefix, shouldn't call the API twice.

- **`RangeCache`** (Python) and an in-memory `Map` (web) reuse an API answer for 5 minutes
- **Least-recently-used eviction** keeps memory bounded (256 ranges in Python, 100 on the web)
- **Polite pacing:** an optional minimum gap between real requests, for checking many passwords at once
- The network view says *"Nothing: reused the answer for 5BAA6 from 12 s ago"* when no request was made

**The security decision:** most caches are saved to disk to survive restarts. Here that would be a privacy leak,
because a file of cached prefixes is a record of which passwords someone checked. So the cache is **memory
only**: no files, no `localStorage`, gone when the program exits or the tab closes. A test checks that the cache
code never opens files, and the browser test confirms the page uses no storage.

Tests use a **fake clock**, so expiry and pacing are tested exactly and instantly, with no real waiting.

## Step 16 (v0.9): Audit a whole password manager

`python -m checker --bulk export.csv` checks every saved password at once and ranks the problems:

```text
SITE              USERNAME           PROBLEMS
Example Bank      alex               breached (900x), reused on 2 entries, weak (fair)
Example Forum     alex_99            breached (1,500,000x), weak (very weak)
```

- **Reads many export formats** (Chrome, Firefox, Bitwarden, 1Password, LastPass, KeePassXC…) by matching
  column names, and handles the invisible "BOM" character some exporters put at the start of the file
- **Finds password reuse:** grouping entries by password shows that one leak unlocks several accounts.
  One-at-a-time checks can't see this
- **Each unique password is checked once,** through the cache and pacing from step 15, or fully offline with `--db`

**Safety rules, each with a test:**

- **Passwords never appear in output.** An end-to-end test runs the real CLI on sample data and fails if any
  password shows up on screen or in the saved report
- **Hidden from debug output too:** the `Entry` record is set up so its password doesn't show when it's printed
  for debugging or in an error message
- **Passwords are dropped from memory** as soon as the check finishes
- The tool ends with a reminder to **delete the export,** which holds every password unencrypted

## Step 17 (v1.0): Browser extension

The checker now comes to you: a Chrome/Edge extension warns you on any sign-up or login form when you type a
breached password.

**The challenge:** an extension that reads password fields on every website is exactly what malware looks like.
So the design had to make misuse impossible, not just promise against it:

1. **Hash in the page, match in the page.** `content.js` hashes the password where it was typed, then sends only
   the 5-character prefix to the background worker. The API's answer comes back, and the match happens in the page.
   The password and full hash never cross into the rest of the extension
2. **One network destination.** `host_permissions` and the extension's CSP allow only `api.pwnedpasswords.com`
3. **Zero extra permissions:** no storage, tabs, history or cookies
4. **Strict message checks:** the background worker accepts only a message from its own extension, shaped exactly
   like `{type: "range", prefix: "5BAA6"}`
5. **Tamper-resistant warning:** drawn in a *closed shadow root*, so the website's code and CSS can't hide or read it

**Tested in a real Chromium browser** with the extension loaded:

| Check | Result |
| --- | --- |
| Breached password in a sign-up form | Warning shown |
| Strong password | No warning |
| Password field added after the page loaded | Caught |
| Fixing the password | Warning disappears |
| Same password twice | One API call (cached) |
| Page tries to read the warning | Can't |
| Any other network request from the extension | None |

`tests/test_extension.py` guards the design on every push, and CI packages a ready-to-install zip.

## v1.0.1: Fixing a failing CI job

CI caught a real bug in my own tests. The "no zxcvbn installed" job failed because one bulk-audit test expected
zxcvbn's strength ratings. Without zxcvbn, the basic scorer rates `Summer2024!` as "Good", so the expected count
of weak passwords was off.

- **Fix:** the test now uses fixed, fake strength results, so it checks the *audit logic* (breaches, reuse,
  ranking) whatever scorer is installed
- **While there:** every file the tests read now names its encoding (UTF-8). Windows defaults to a different one
- **Robustness:** a site name with characters a Windows console can't show (like an emoji) no longer crashes the
  report

## v1.0.2: The CI was red from the start, and why

Every CI run had failed since step 12. The real cause turned out to be outside the code, in **Python 3.9 on
`ubuntu-latest`**:

> The version '3.9' with architecture 'x64' was not found for Ubuntu 26.04.

GitHub had moved `ubuntu-latest` to Ubuntu 26.04 and stopped building Python 3.9 for it. 3.9 reached end of life in
October 2025, so it no longer gets security fixes.

- **Fix:** support only Python versions that still get security updates. The minimum is now **3.10**, and CI tests
  3.10 to 3.14
- **Found by checking, not guessing:** I checked GitHub's own list of Python builds per Ubuntu version before picking
  the new range
- **Also:** updated the CI actions (checkout, setup-python, setup-node, upload-artifact) to their Node 24 versions,
  clearing the deprecation warnings

**Lesson:** "it passes on my machine" isn't "it passes in CI". The failure was in the *environment*, which can
change under you without a single line of your code changing. Read the CI error before you fix anything.

## What I learned

- Privacy can be designed into an API: k-anonymity lets a server help you without learning your secret
- Hashing is not encryption, and the right hash depends on the job (lookup vs storage)
- Making code testable (passing in the network call) makes security properties provable
- Randomness has to be both secure *and* uniform: `Math.random()` and `x % n` each break it in a different way
- Security promises are stronger when the platform enforces them: a CSP turns "we don't send your data" into "the browser won't let us"
- Binary search works on bytes, not just arrays: you can search a 40 GB file in ~36 reads without loading it
- Performance features can leak data: a cache is a log of what you looked up, so decide where it lives on purpose
- A tool that handles secrets needs tests for what it must NOT do, such as print a password, as much as for what it does
- When your tool looks like malware (it reads passwords on every site), design it so misuse is impossible, and make that checkable
- "Strong" is not one number: the same password can survive centuries or 10 seconds, depending on the attack

## Screenshots to capture for the post

- [ ] `python -m checker --explain` showing the 5-character prefix
- [ ] A breached result for an obviously bad password like `password123`
- [ ] The web page showing the highlighted prefix
- [ ] `pytest -v` all passing
- [ ] The Actions tab with every job green, and the badge on the README
- [ ] `--bulk examples/sample-export.csv` showing breached and reused entries (fake data only)
- [ ] The extension warning on a demo sign-up form (`examples/signup-demo.html`)
- [ ] The network view open next to the browser's own Network tab, showing the same request
- [ ] The generator making a passphrase, then "Check it" showing centuries to crack
