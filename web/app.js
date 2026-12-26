"use strict";
// Page logic. Loaded as a file (not inline) so the Content Security Policy can forbid inline scripts.
const $ = id => document.getElementById(id);

async function sha1Hex(text) {
  const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

// In-memory cache of API responses (mirrors checker/core.py RangeCache).
// Memory only: nothing is written to localStorage or disk, so no record of your checks is left behind.
// Closing or reloading the tab empties it.
const CACHE_TTL_MS = 5 * 60 * 1000, CACHE_MAX = 100;
const rangeCache = new Map();   // prefix -> { body, at }; Map keeps insertion order for LRU

async function fetchRange(prefix, url) {
  const hit = rangeCache.get(prefix);
  if (hit && performance.now() - hit.at < CACHE_TTL_MS) {
    rangeCache.delete(prefix); rangeCache.set(prefix, hit);   // mark as recently used
    return { body: hit.body, fromCache: true, ageS: Math.round((performance.now() - hit.at) / 1000), ms: 0 };
  }
  const started = performance.now();
  const res = await fetch(url, { headers: { "Add-Padding": "true" } });
  if (!res.ok) throw new Error(`API returned ${res.status}`);
  const body = await res.text();
  rangeCache.delete(prefix);
  rangeCache.set(prefix, { body, at: performance.now() });
  while (rangeCache.size > CACHE_MAX) rangeCache.delete(rangeCache.keys().next().value);
  return { body, fromCache: false, ageS: 0, ms: Math.round(performance.now() - started) };
}

async function checkBreach(hash) {
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const url = `https://api.pwnedpasswords.com/range/${prefix}`;
  const { body, fromCache, ageS, ms } = await fetchRange(prefix, url);
  const lines = body.split(/\r?\n/).filter(Boolean);
  let count = 0, real = 0;
  for (const line of lines) {
    const [s, c] = line.split(":");
    if (+c > 0) real++;
    if (s === suffix) count = parseInt(c, 10) || 0;
  }
  // Everything shown in the network view comes from this one real request
  return { count, real, padding: lines.length - real, bytes: new TextEncoder().encode(body).length, ms, url, fromCache, ageS };
}

// Mirrors checker/core.py analyze_strength
const COMMON = ["password","passw0rd","qwerty","letmein","welcome","admin","login","monkey","dragon",
  "master","football","baseball","iloveyou","sunshine","princess","shadow","superman","trustno1","abc123"];
const ROWS = ["qwertyuiop","asdfghjkl","zxcvbnm","1234567890","abcdefghijklmnopqrstuvwxyz"];

function charsetSize(pw) {
  let n = 0;
  if (/[a-z]/.test(pw)) n += 26;
  if (/[A-Z]/.test(pw)) n += 26;
  if (/[0-9]/.test(pw)) n += 10;
  if (/[!-\/:-@\[-`{-~ ]/.test(pw)) n += 33;
  if (/[^\x00-\x7f]/.test(pw)) n += 100;
  return n;
}
function hasSequence(pw, run = 4) {
  const low = pw.toLowerCase();
  return ROWS.some(row => {
    for (let i = 0; i + run <= row.length; i++) {
      const c = row.slice(i, i + run);
      if (low.includes(c) || low.includes([...c].reverse().join(""))) return true;
    }
    return false;
  });
}
function analyze(pw) {
  const issues = [], tips = [];
  let entropy = pw ? pw.length * Math.log2(charsetSize(pw)) : 0;
  if (pw.length < 8) { issues.push(`Only ${pw.length} characters long`);
    tips.push("Use at least 12 characters; a passphrase of 4+ random words works well"); }
  else if (pw.length < 12) { issues.push("Shorter than 12 characters"); tips.push("Add a few more characters or words"); }
  const low = pw.toLowerCase();
  const leet = low.replace(/[0134@$5!]/g, ch => ({"0":"o","1":"i","3":"e","4":"a","@":"a","$":"s","5":"s","!":"i"})[ch]);
  if (COMMON.some(w => low.includes(w) || leet.includes(w))) {
    issues.push("Contains a very common password word");
    tips.push("Avoid well-known words like 'password' or 'qwerty', even with symbol swaps");
    entropy = Math.min(entropy, 20);
  }
  if (/(.)\1{2,}/.test(pw)) { issues.push("Repeats the same character 3+ times"); entropy *= 0.8; }
  if (hasSequence(pw)) { issues.push("Contains a keyboard or alphabet sequence (like 'abcd' or 'qwer')"); entropy *= 0.8; }
  if (/(19|20)\d{2}/.test(pw)) { issues.push("Contains what looks like a year"); tips.push("Years and birthdays are easy to guess"); }
  if (pw && charsetSize(pw) <= 26) tips.push("Mix in uppercase letters, numbers or symbols, or make it longer");
  const levels = [[28,0,"Very weak"],[36,1,"Weak"],[60,2,"Fair"],[80,3,"Good"],[Infinity,4,"Strong"]];
  const [, score, label] = levels.find(([max]) => entropy < max);
  if (!tips.length && score < 4) tips.push("Use a password manager to generate and store long random passwords");
  return { score, label, bits: Math.round(entropy * 10) / 10, issues, tips };
}

const LABELS = ["Very weak","Weak","Fair","Good","Strong"];
const SCENARIOS = {
  online_throttling_100_per_hour: "Guessing on a login page with rate limits",
  offline_slow_hashing_1e4_per_second: "Stolen database, slow hash (bcrypt)",
  offline_fast_hashing_1e10_per_second: "Stolen database, fast hash, GPU rig",
};

// Mirrors checker/core.py estimate_strength: zxcvbn if loaded, else the basic scorer
function estimate(pw) {
  if (typeof window.zxcvbn !== "function") return { ...analyze(pw), engine: "basic", crack: {} };
  const r = window.zxcvbn(pw.slice(0, 100));
  const crack = {};
  for (const [k, label] of Object.entries(SCENARIOS)) crack[label] = String(r.crack_times_display[k]);
  return {
    score: r.score, label: LABELS[r.score], bits: Math.round(r.guesses_log10 * 3.3219 * 10) / 10,
    issues: r.feedback.warning ? [r.feedback.warning] : [], tips: r.feedback.suggestions || [],
    engine: "zxcvbn", crack,
  };
}

function renderStrength(r) {
  const colors = ["#f85149","#f0883e","#d29922","#3fb950","#2ea043"];
  $("label").textContent = r.label;
  $("bits").textContent = `(${r.score}/4, ~${r.bits} bits, via ${r.engine})`;
  $("crack").replaceChildren();
  for (const [scenario, when] of Object.entries(r.crack)) {
    const tr = document.createElement("tr");
    tr.append(Object.assign(document.createElement("td"), { textContent: scenario }),
              Object.assign(document.createElement("td"), { textContent: when }));
    $("crack").append(tr);
  }
  $("crackWrap").hidden = !Object.keys(r.crack).length;
  $("bar").style.width = `${(r.score + 1) * 20}%`;
  $("bar").style.background = colors[r.score];
  $("issues").replaceChildren(); $("tips").replaceChildren();
  r.issues.forEach(t => $("issues").append(Object.assign(document.createElement("li"), { textContent: t })));
  r.tips.forEach(t => $("tips").append(Object.assign(document.createElement("li"), { textContent: t })));
  $("tipsWrap").hidden = !r.tips.length;
  $("strength").hidden = false;
}

// ---- Generator (mirrors checker/generator.py) ----
// Uniform random integer in [0, n) from the browser's secure generator.
// Rejection sampling avoids "modulo bias": plain `x % n` would make some values slightly more likely.
function randomIndex(n) {
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % n;
}
const pick = s => s[randomIndex(s.length)];

function generatePassphrase(words = 5) {
  const list = window.EFF_WORDLIST;
  const chosen = Array.from({ length: words }, () => pick(list));
  const cap = chosen.map(w => w[0].toUpperCase() + w.slice(1));
  cap[randomIndex(words)] += String(randomIndex(10));
  const bits = words * Math.log2(list.length) + Math.log2(words) + Math.log2(10);
  return { secret: cap.join("-"), bits };
}

function generatePassword(length = 20) {
  const strip = g => [...g].filter(c => !"l1IO0".includes(c)).join("");
  const groups = ["abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "0123456789", "!@#$%^&*-_=+?"].map(strip);
  const alphabet = groups.join("");
  const chars = groups.map(pick);
  while (chars.length < length) chars.push(pick(alphabet));
  for (let i = chars.length - 1; i > 0; i--) {           // Fisher-Yates shuffle, secure randomness
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return { secret: chars.join(""), bits: length * Math.log2(alphabet.length) };
}

let genMode = "phrase";
for (const [id, mode] of [["modePhrase", "phrase"], ["modeRandom", "random"]]) {
  $(id).addEventListener("click", () => {
    genMode = mode;
    $("modePhrase").setAttribute("aria-pressed", mode === "phrase");
    $("modeRandom").setAttribute("aria-pressed", mode === "random");
    runGenerate();
  });
}
function runGenerate() {
  if (genMode === "phrase" && !window.EFF_WORDLIST) { $("genOut").textContent = "Word list failed to load."; return; }
  const { secret, bits } = genMode === "phrase" ? generatePassphrase() : generatePassword();
  $("genOut").textContent = secret;
  $("genBits").textContent = `~${bits.toFixed(1)} bits of real randomness`;
  $("copy").disabled = $("checkIt").disabled = false;
  $("copy").textContent = "Copy";
}
$("generate").addEventListener("click", runGenerate);
$("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("genOut").textContent); $("copy").textContent = "Copied"; }
  catch { $("copy").textContent = "Select and copy manually"; }
});
$("checkIt").addEventListener("click", () => {
  $("pw").value = $("genOut").textContent;
  $("form").requestSubmit();
  window.scrollTo({ top: 0, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
});

$("show").addEventListener("change", e => { $("pw").type = e.target.checked ? "text" : "password"; });

$("form").addEventListener("submit", async e => {
  e.preventDefault();
  const pw = $("pw").value;
  if (!pw) return;
  $("go").disabled = true;
  const hash = await sha1Hex(pw);
  $("prefix").textContent = hash.slice(0, 5);
  $("suffix").textContent = hash.slice(5);
  $("matches").textContent = "…";
  $("privacy").hidden = false;
  renderStrength(estimate(pw));
  $("breach").hidden = false;
  $("breachText").className = "result";
  $("breachText").textContent = "Checking…";
  try {
    const { count, real, padding, bytes, ms, url, fromCache, ageS } = await checkBreach(hash);
    $("matches").textContent = real.toLocaleString();
    $("netReq").textContent = fromCache ? `Nothing: reused the answer for ${url.slice(-5)} from ${ageS} s ago`
                                        : `GET ${url}`;
    $("netHdr").hidden = fromCache;
    const entries = `${real.toLocaleString()} real hash endings + ${padding.toLocaleString()} fake padding entries`;
    $("netRes").textContent = fromCache ? `From this tab's memory (no request): ${entries}`
                                        : `${(bytes / 1024).toFixed(1)} KB in ${ms} ms: ${entries}`;
    $("netKept").textContent = String(hash.length - 5);
    $("netWrap").hidden = false;
    if (count) {
      $("breachText").className = "result bad";
      $("breachText").textContent = `Breached: seen ${count.toLocaleString()} times. Don't use this password.`;
    } else {
      $("breachText").className = "result ok";
      $("breachText").textContent = "Not found in known breaches.";
    }
  } catch (err) {
    $("breachText").textContent = `Couldn't reach the breach API (${err.message}). Strength check still works.`;
  } finally {
    $("go").disabled = false;
  }
});
