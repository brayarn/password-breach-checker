"use strict";
// Runs on web pages. When you leave a password field, it:
//   1. hashes the password here, in the page (SHA-1 via the browser's Web Crypto)
//   2. sends ONLY the first 5 hash characters to the extension's background worker
//   3. matches the rest of the hash here, against the list the API returned
// The password and the full hash never leave this script.

(() => {
  if (!globalThis.crypto?.subtle) return;  // hashing needs a secure (https) page

  const BADGE_ATTR = "data-pbc-badge";
  const checked = new WeakMap();  // field -> fingerprint of the value last checked (not the password)

  async function sha1(text) {
    const buf = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(text));
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
  }

  function requestRange(prefix) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type: "range", prefix }, reply => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
        reply?.ok ? resolve(reply.body) : reject(new Error(reply?.error || "no reply"));
      });
    });
  }

  function countIn(body, suffix) {
    for (const line of body.split(/\r?\n/)) {
      const [s, c] = line.split(":");
      if (s === suffix) return parseInt(c, 10) || 0;
    }
    return 0;
  }

  // The warning lives in a closed shadow root, so the page's CSS can't restyle or hide it
  function badgeFor(field) {
    let host = field.parentElement?.querySelector(`[${BADGE_ATTR}]`);
    if (host && host.__pbcFor === field) return host;
    host = document.createElement("span");
    host.setAttribute(BADGE_ATTR, "");
    host.__pbcFor = field;
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `<style>
        :host { all: initial; display: block; }
        div { font: 13px/1.4 system-ui, sans-serif; margin: 6px 0; padding: 8px 10px; border-radius: 6px;
              background: #fff1f0; color: #7a1610; border: 1px solid #f5c2be; max-width: 420px; }
        b { font-weight: 600; }
      </style><div role="alert"></div>`;
    host.__pbcBox = root.querySelector("div");
    field.insertAdjacentElement("afterend", host);
    return host;
  }

  function clearBadge(field) {
    const host = field.parentElement?.querySelector(`[${BADGE_ATTR}]`);
    if (host && host.__pbcFor === field) host.remove();
  }

  async function check(field) {
    const value = field.value;
    if (!value) { clearBadge(field); return; }
    const hash = await sha1(value);
    if (checked.get(field) === hash) return;
    checked.set(field, hash);
    let count;
    try {
      count = countIn(await requestRange(hash.slice(0, 5)), hash.slice(5));
    } catch {
      return;  // offline or API down: stay quiet rather than nag
    }
    if (field.value !== value) return;  // user kept typing; a newer check will run
    if (!count) { clearBadge(field); return; }
    const box = badgeFor(field).__pbcBox;
    box.textContent = "";
    const strong = document.createElement("b");
    strong.textContent = "This password has appeared in data breaches";
    box.append(strong, ` (${count.toLocaleString()} times). Attackers try these first. Please choose a different one.`);
  }

  // Event delegation catches password fields added later by single-page apps too
  document.addEventListener("focusout", e => {
    const field = e.target;
    if (field instanceof HTMLInputElement && field.type === "password") check(field);
  }, true);
  document.addEventListener("input", e => {
    const field = e.target;
    if (field instanceof HTMLInputElement && field.type === "password" && !field.value) clearBadge(field);
  }, true);
})();
