"use strict";
// Background service worker: the ONLY part of the extension that talks to the network.
// It receives a 5-character hash prefix, never a password or full hash, and returns the API's range.
// The manifest's host_permissions and CSP mean it can reach api.pwnedpasswords.com and nothing else.

const TTL_MS = 5 * 60 * 1000;
const MAX_ENTRIES = 100;
const cache = new Map();   // in memory only; cleared whenever the browser stops this worker

async function getRange(prefix) {
  const hit = cache.get(prefix);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.body;
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
    headers: { "Add-Padding": "true" },
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (!res.ok) throw new Error(`API returned ${res.status}`);
  const body = await res.text();
  cache.set(prefix, { body, at: Date.now() });
  while (cache.size > MAX_ENTRIES) cache.delete(cache.keys().next().value);
  return body;
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  // Only accept messages from our own content script, in the exact expected shape
  if (sender.id !== chrome.runtime.id || msg?.type !== "range" || !/^[0-9A-F]{5}$/.test(msg.prefix)) {
    return false;
  }
  getRange(msg.prefix).then(body => reply({ ok: true, body }), err => reply({ ok: false, error: String(err) }));
  return true;  // we'll reply asynchronously
});
