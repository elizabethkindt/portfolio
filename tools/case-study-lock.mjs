#!/usr/bin/env node
// Password gate for the case study pages.
//
// Each case study is encrypted (AES-256-GCM, key derived from the password
// with PBKDF2) and wrapped in a small password page. The readable case study
// is not in the published file, so viewing the page source does not reveal it.
//
// Usage (run from the repo root, password is never stored in this repo):
//   PORTFOLIO_PASSWORD='...' node tools/case-study-lock.mjs lock
//   PORTFOLIO_PASSWORD='...' node tools/case-study-lock.mjs unlock
//
// To edit a case study: unlock, edit, lock again, then commit. Never commit
// the pages while they are unlocked.

import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PAGES = ['onetrav.html', 'ai-assistant.html', 'salesforce.html', 'work-item-distribution.html'];
const MARKER = '<!-- case-study-lock:v1 -->';
const ITERATIONS = 600000;

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (str) => new Uint8Array(Buffer.from(str, 'base64'));

async function deriveKey(password, salt) {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const isLocked = (html) => html.includes(MARKER);
const meta = (html) => JSON.parse(html.match(/<script id="lock-meta" type="application\/json">(.*?)<\/script>/s)[1]);
const payload = (html) => html.match(/<script id="lock-data" type="application\/octet-stream">(.*?)<\/script>/s)[1].trim();

function gatePage(source, { salt, iv, data }) {
  const header = source.match(/<header class="site-header">.*?<\/header>/s)?.[0] ?? '';
  const logoCss = source.match(/<style>\s*\/\* ===== Logo.*?<\/style>/s)?.[0] ?? '';
  const cursor = source.match(/body \{[^}]*?(cursor: url\('data:image\/svg\+xml;base64,[^']+'\)[^;]*;)/s)?.[1] ?? '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
${MARKER}
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="robots" content="noindex, nofollow">
<title>Protected Case Study | Elizabeth Kindt</title>
<link rel="icon" href="favicon.ico" sizes="any">
<link rel="icon" href="favicon-64.png" type="image/png">
<link rel="apple-touch-icon" href="apple-touch-icon.png">
<link href="https://fonts.googleapis.com/css2?family=Fraunces:ital,opsz,wght,SOFT,WONK@1,9..144,100..900,0..100,0..1&display=swap" rel="stylesheet">
<link href="https://fonts.googleapis.com/css2?family=Fraunces:opsz,wght@9..144,500;9..144,600&family=Archivo:wght@400;500;600&display=swap" rel="stylesheet">
${logoCss}
<style>
:root {
  --color-bg: #FAF8F4; --color-surface: #F2E3DC; --color-accent: #8C4F52;
  --color-accent-deep: #2E1A14; --color-rose: #CE8577; --color-rose-deep: #A8555F;
  --color-text-secondary: #86786C; --color-text-primary: #2E1A14; --color-white: #FFFFFF;
  --font-display: 'Fraunces', serif; --font-body: 'Archivo', sans-serif;
  --text-xs: 0.75rem; --text-sm: 0.9375rem; --text-base: 1.0625rem;
  --space-1: 0.5rem; --space-2: 1rem; --space-3: 1.5rem; --space-4: 2rem; --space-5: 3rem;
  --max-width: 1120px; --radius-sm: 6px; --radius-lg: 24px;
  --ease: cubic-bezier(0.4, 0, 0.2, 1); --duration: 0.4s;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: var(--font-body); background: var(--color-bg); color: var(--color-text-primary); font-size: var(--text-base); line-height: 1.6; -webkit-font-smoothing: antialiased; min-height: 100vh; display: flex; flex-direction: column; ${cursor} }
a { color: inherit; text-decoration: none; }
.site-header { position: sticky; top: 0; z-index: 50; background: rgba(250, 248, 244, 0.85); backdrop-filter: blur(8px); border-bottom: 1px solid rgba(36, 28, 24, 0.1); }
.site-header__inner { max-width: var(--max-width); margin: 0 auto; padding: var(--space-2) var(--space-4); display: grid; grid-template-columns: auto 1fr; align-items: center; column-gap: var(--space-4); }
.site-header nav { justify-self: end; }
.logo-lockup { justify-self: start; display: flex; align-items: center; gap: 0.55rem; }
.nav-links { display: flex; gap: var(--space-4); list-style: none; }
.nav-links a { font-family: var(--font-display); font-size: var(--text-sm); font-weight: 500; position: relative; padding: var(--space-1) 0; }
.nav-links a::after { content: ''; position: absolute; left: 0; bottom: -2px; width: 0; height: 2px; background: var(--color-accent-deep); transition: width var(--duration) var(--ease); }
.nav-links a:hover::after, .nav-links a[aria-current="page"]::after { width: 100%; }
.logo-lockup__text { display: flex; flex-direction: column; line-height: 1; }
.logo-lockup__name { font-family: var(--font-display); font-weight: 600; font-size: 1.05rem; }
.logo-lockup__tagline-wrap { display: inline-block; margin-left: 2px; overflow: hidden; height: 1em; line-height: 1; }
.logo-lockup__tagline { display: inline-block; font-weight: 600; font-size: 0.62rem; letter-spacing: 0.13em; text-transform: uppercase; color: #9E5A60; white-space: nowrap; }

.gate { flex: 1; display: grid; place-items: center; padding: var(--space-5) var(--space-3); }
.gate__card { width: 100%; max-width: 30rem; background: var(--color-white); border: 1px solid rgba(36, 28, 24, 0.1); border-radius: var(--radius-lg); padding: var(--space-5) var(--space-4); box-shadow: 0 24px 60px -32px rgba(46, 26, 20, 0.35); }
.gate__lock { width: 44px; height: 44px; border-radius: 50%; background: var(--color-surface); color: var(--color-rose-deep); display: grid; place-items: center; margin-bottom: var(--space-3); }
.gate__eyebrow { display: block; font-size: var(--text-xs); font-weight: 600; letter-spacing: 0.13em; text-transform: uppercase; color: #9E5A60; margin-bottom: var(--space-1); }
.gate h1 { font-family: var(--font-display); font-weight: 600; font-size: 1.75rem; line-height: 1.15; letter-spacing: -0.01em; margin-bottom: var(--space-2); }
.gate p { color: var(--color-text-secondary); font-size: var(--text-sm); }
.gate p a, .gate__back { color: var(--color-accent); text-decoration: underline; text-underline-offset: 3px; }
.gate form { margin-top: var(--space-3); }
.gate label { display: block; font-size: var(--text-sm); font-weight: 600; margin-bottom: 0.4rem; }
.gate__row { display: flex; gap: var(--space-1); }
.gate input { flex: 1; min-width: 0; font: inherit; color: inherit; padding: 0.7rem 0.9rem; border: 1px solid rgba(36, 28, 24, 0.25); border-radius: var(--radius-sm); background: var(--color-bg); }
/* A masked text field instead of a true password field, so browsers and password managers do not autofill it. */
.gate__secret { -webkit-text-security: disc; }
.gate input:focus-visible, .gate button:focus-visible { outline: 2px solid var(--color-accent-deep); outline-offset: 2px; }
.gate button { font: inherit; font-weight: 600; color: var(--color-white); background: var(--color-accent-deep); border: 0; border-radius: var(--radius-sm); padding: 0.7rem 1.1rem; white-space: nowrap; transition: background var(--duration) var(--ease); }
.gate button:hover:not(:disabled) { background: var(--color-accent); }
.gate button:disabled { opacity: 0.6; }
.gate__error { min-height: 1.5em; margin-top: 0.5rem; color: #A1352B !important; font-weight: 500; }
.gate__back { display: inline-block; margin-top: var(--space-2); font-size: var(--text-sm); }
@media (max-width: 520px) {
  .site-header__inner { padding: var(--space-2); column-gap: var(--space-2); }
  .nav-links { gap: var(--space-2); }
  .gate__row { flex-direction: column; }
  .gate__card { padding: var(--space-4) var(--space-3); }
}
</style>
</head>
<body>

${header}

<main class="gate">
  <div class="gate__card" id="gateCard" hidden>
    <div class="gate__lock" aria-hidden="true">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>
    </div>
    <span class="gate__eyebrow">Protected case study</span>
    <h1>This case study is password protected.</h1>
    <p>I share this work by request. Enter the password to view it, or <a href="contact.html">get in touch</a> and I will send it over.</p>
    <form id="gateForm" autocomplete="off">
      <label for="gateCode">Password</label>
      <div class="gate__row">
        <input type="text" id="gateCode" name="case-study-access" class="gate__secret" required autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" data-1p-ignore data-lpignore="true" data-bwignore data-form-type="other" aria-describedby="gateError">
        <button type="submit" id="gateSubmit">View case study</button>
      </div>
      <p class="gate__error" id="gateError" role="alert"></p>
    </form>
    <a class="gate__back" href="work.html">Back to all work</a>
  </div>
  <noscript><p>This case study needs JavaScript turned on to unlock.</p></noscript>
</main>

<script id="lock-meta" type="application/json">${JSON.stringify({ salt, iv, iterations: ITERATIONS })}</script>
<script id="lock-data" type="application/octet-stream">${data}</script>
<script>
(function () {
  var STORE = 'ek-case-study-key';
  var meta = JSON.parse(document.getElementById('lock-meta').textContent);
  var card = document.getElementById('gateCard');
  var form = document.getElementById('gateForm');
  var input = document.getElementById('gateCode');
  var button = document.getElementById('gateSubmit');
  var error = document.getElementById('gateError');

  function bytes(str) { var bin = atob(str), out = new Uint8Array(bin.length); for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
  function text(buf) { var b = new Uint8Array(buf), s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); }
  function remembered() { try { return sessionStorage.getItem(STORE); } catch (e) { return null; } }
  function remember(v) { try { v ? sessionStorage.setItem(STORE, v) : sessionStorage.removeItem(STORE); } catch (e) {} }

  function keyFromPassword(password) {
    return crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']).then(function (m) {
      return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: bytes(meta.salt), iterations: meta.iterations, hash: 'SHA-256' }, m, { name: 'AES-GCM', length: 256 }, true, ['decrypt']);
    });
  }
  function open(key) {
    var data = bytes(document.getElementById('lock-data').textContent.trim());
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(meta.iv) }, key, data).then(function (plain) {
      return crypto.subtle.exportKey('raw', key).then(function (raw) {
        remember(text(raw));
        var html = new TextDecoder().decode(plain);
        return parsed.then(function () { document.open(); document.write(html); document.close(); });
      });
    });
  }
  // Wait for this page to finish parsing before swapping in the case study.
  var parsed = new Promise(function (done) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', done); else done();
  });
  function showForm() { card.hidden = false; input.focus(); }

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    error.textContent = '';
    button.disabled = true; button.textContent = 'Unlocking';
    keyFromPassword(input.value).then(open).catch(function () {
      button.disabled = false; button.textContent = 'View case study';
      error.textContent = 'That password did not match. Please try again.';
      input.select();
    });
  });

  if (!window.crypto || !crypto.subtle) { showForm(); error.textContent = 'This browser cannot unlock the page. Please try a current browser.'; return; }
  var saved = remembered();
  if (!saved) { showForm(); return; }
  crypto.subtle.importKey('raw', bytes(saved), { name: 'AES-GCM' }, true, ['decrypt']).then(open).catch(function () { remember(null); showForm(); });
})();
</script>
</body>
</html>
`;
}

async function main() {
  const mode = process.argv[2];
  const password = process.env.PORTFOLIO_PASSWORD;
  if (!['lock', 'unlock'].includes(mode) || !password) {
    console.error("Usage: PORTFOLIO_PASSWORD='...' node tools/case-study-lock.mjs <lock|unlock>");
    process.exit(1);
  }
  const files = PAGES.map((name) => ({ name, file: path.join(ROOT, name), html: readFileSync(path.join(ROOT, name), 'utf8') }));

  if (mode === 'lock') {
    // One salt for every page, so unlocking one case study unlocks the rest for that visit.
    const existing = files.find((f) => isLocked(f.html));
    const salt = existing ? unb64(meta(existing.html).salt) : crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(password, salt);
    if (existing) {
      const m = meta(existing.html);
      await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, key, unb64(payload(existing.html)))
        .catch(() => { throw new Error('Password does not match the pages that are already locked.'); });
    }
    for (const f of files) {
      if (isLocked(f.html)) { console.log(`already locked  ${f.name}`); continue; }
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(f.html));
      writeFileSync(f.file, gatePage(f.html, { salt: b64(salt), iv: b64(iv), data: b64(data) }));
      console.log(`locked          ${f.name}`);
    }
  } else {
    for (const f of files) {
      if (!isLocked(f.html)) { console.log(`already unlocked ${f.name}`); continue; }
      const m = meta(f.html);
      const key = await deriveKey(password, unb64(m.salt));
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.iv) }, key, unb64(payload(f.html)))
        .catch(() => { throw new Error(`Wrong password for ${f.name}.`); });
      writeFileSync(f.file, new TextDecoder().decode(plain));
      console.log(`unlocked        ${f.name}`);
    }
  }
}

main().catch((e) => { console.error(e.message); process.exit(1); });
