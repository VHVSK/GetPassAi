# Password Vault

A free site for storing service names and passwords — for everyone,
no ads, no paywall. Voluntary donations keep it running:
https://donatello.to/ViktorVyhivskyi

It started as a small personal tool: I use an AI assistant for everyday work, and it often needs to sign in to websites and apps on my behalf. I didn't want to paste passwords into chats or type them myself every time — so I built a vault where the assistant can copy a password without ever seeing it. Since 2026-11-21 it is a free public service.

The main idea: an assistant (an AI helper) can enter a password into an
app (for example, a webmail or a work system) **without seeing the
password itself**. It opens the site in a browser, finds the password by
service name, presses "Copy" and pastes the password into the app's form.
The password travels only inside the device: browser → clipboard → app.

## 2026-11-21 update (v1.1)

- **Free public service.** Registration is open to everyone
  (`ALLOW_REGISTRATION => true` in `config.php`); donations are
  voluntary and change nothing about access. A "Support this project"
  link (Donatello) is on the sign-in, registration and vault pages.
  Live at https://getpassai.com.
- **Security headers.** `Content-Security-Policy` (strict, `'self'`
  only — no inline scripts, no external resources),
  `Strict-Transport-Security` (HTTPS only), `Permissions-Policy`
  (camera/microphone/geolocation/payment off), plus the earlier
  `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`.
- **New design.** Simple, restrained, modern stylesheet
  (`assets/style.css`): system fonts, one accent color, clean cards
  and forms, dark theme via `prefers-color-scheme`, mobile-friendly.
- **Security plan.** Full improvement + audit plan:
  `security-plan-2026-11-21.md` (not part of the deployed site).
  Verdict: no critical vulnerabilities found in the code; the main
  risks are architectural — SRP sign-in is done (phase 3, the server
  never sees the site password), and there is no account recovery yet
  (phase 4).

## 2026-11-30 update (key derivation v2)

- The SRP secret and the AES vault key are now both derived from one
  PBKDF2 run through HKDF (see "How it is safe"). Before, the SRP
  verifier came from a fast SHA-256, which made offline guessing cheap
  after a database leak.
- Sign-in no longer reveals whether a username exists (the fake salt for
  unknown names is stable). Optional `SERVER_SECRET` in `config.php`
  (see `config.php.example`).
- **Breaking change:** accounts and entries created before this update
  cannot sign in and their entries cannot be decrypted. Delete the old
  accounts (`DELETE FROM users;` — entries go with them) and register again.
- Fixed a redirect loop between `login.php` and `vault.php` when the PHP
  session was alive but the tab had no key.
- Sign-in limits (15 minutes): 5 failures per username+IP, 20 per IP,
  100 per username — a stranger can no longer lock the owner out. Old
  attempt rows are cleaned up automatically. Sign-ups are limited to
  5 per hour per IP.
- `logout.php` now signs out only on POST with the CSRF token. The CSRF
  token is renewed at sign-in. A duplicate username in a race returns 409
  instead of 500. The password generator no longer has modulo bias.
- The HTTPS redirect is skipped only when both the peer address and the
  `Host` header are localhost (behind a reverse proxy on the same machine
  everyone used to look "local").

## How it is safe (threat model)

- **The server stores only ciphertext.** Service names, usernames and
  passwords are encrypted in the browser (WebCrypto, AES-256-GCM) before
  being sent. The server only receives: salt, IV and encrypted data
  (base64). A hosting admin, or anyone who gets the database, will see
  only unreadable strings.
- **The encryption key is derived in the browser** from the site password
  (PBKDF2-SHA256, 600,000 iterations, per-user salt, then split with HKDF
  into two independent secrets: one for SRP sign-in and one for the AES-256
  vault key). Because the SRP verifier on the server is built from the slow
  PBKDF2 output, a leaked database cannot be attacked with a fast hash.
  The vault key lives only
  in the `sessionStorage` of the current tab: close the tab and the key
  is gone — you have to sign in again (the browser will fill in the
  username and password).
- **The password is never shown in plain text** while the assistant is
  working: in the list it is masked (••••••••), and there is only a
  "Copy" button. The "Show" button reveals the password for 10 seconds —
  only a human presses it, never the assistant.
- **The app tries to clear the clipboard** after 60 seconds or when
  the tab is closed (see "Clipboard limits" below; this is not
  guaranteed). 60 seconds (not 15) is deliberate: the assistant
  needs time to switch to the app tab and reach the password field.
  The time can be changed with the
  `COPY_CLEAR_SECONDS` constant in `assets/app.js`.

Honest limitations (important to understand):

- The site password **never reaches the server**: sign-in uses SRP-6a
  (see `srp.php` and `assets/srp.js`). The server stores only a salt and
  a verifier, and the sign-in answer does not reveal whether a username
  exists. If the database leaks, an attacker can still try to guess weak
  passwords offline (each guess costs a full PBKDF2 run), so choose a long
  password.
- **If you forget the site password, the entries cannot be recovered.**
  The server cannot reset the password and decrypt the data. Remember
  the password and save it in the browser.
- **Clipboard limits.** GetPassAi does not choose the entry, does not
  check where you paste, and cannot verify the target site or app — you
  (or the assistant you authorize) must confirm that before pasting.
  After you press Copy, the app only *attempts* to overwrite the current
  clipboard with an empty string after 60 seconds or when the tab is
  closed. Browsers may refuse that write (for example when the tab is not
  focused), and the app cannot always detect it. If you copy something
  else in the meantime, the timer will overwrite that too. Clearing the
  current clipboard does not remove the password from Windows clipboard
  history (Win+V) and does not undo any clipboard sync that has already
  happened. Turn clipboard history and sync off, or clear the history
  yourself, if that matters to you. After pasting, copy something
  harmless (for example, the username) to overwrite the password.
- The "Show" button exists for humans. If the password ever appears on
  screen in plain text while the assistant is taking screenshots, a
  screenshot will capture it. The assistant never presses this button.

## Files

```
index.php            — home: landing page with a sign-in form for guests; signed-in users go to the vault
login.php            — sign-in page
register.php         — registration page
logout.php           — sign-out
vault.php            — vault page (search, list, add entry)
api.php              — JSON API: SRP register/challenge/verify, logout, list, save, delete
common.php           — session, database (PDO), CSRF, security headers
srp.php              — SRP-6a (server side)
config.php.example   — example settings (copy to config.php)
schema.sql           — database schema (users, vault_entries, login_attempts)
migrate-srp.sql      — one-off migration of an old (pre-SRP) database
assets/app.js        — browser logic: key derivation, WebCrypto, search, copying
assets/srp.js        — SRP-6a (browser side)
assets/style.css     — styling (mobile-friendly)
README.md            — this file
```

## Deploying on standard PHP hosting

1. **Subdomain and HTTPS.** Create a subdomain (for example,
   `passwords.your-domain.ua`). Enable HTTPS (Let's Encrypt on the
   hosting — usually one click). **Without HTTPS the site will not work**:
   browser encryption (WebCrypto) is only available over HTTPS or
   localhost.
2. **Database.** Create a MySQL database and a user with rights to it
   (hosting panel → MySQL). Remember the database name, username and
   password.
3. **Import the schema.** In phpMyAdmin open the database → "Import" →
   choose `schema.sql` → run. The tables `users`, `vault_entries`,
   `login_attempts` will be created.
4. **Settings.** Copy `config.php.example` to `config.php` and fill in
   `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASS`.
   Leave `ALLOW_REGISTRATION` as `true` until everyone has registered.
5. **Upload the files.** Upload all files to the subdomain root
   (via FTP or the hosting file manager). Make sure `config.php` sits
   next to `index.php`.
6. **Registration.** Open the site, register the first user, then
   other users register their own accounts from their own devices.
   Each user has **their own** account and **their own** entries (one
   user's entries are not visible to the other).
7. **Turn off registration.** After everyone has registered, set
   `'ALLOW_REGISTRATION' => false` in `config.php` — so no stranger
   can create an account.
8. **Save the sign-in in the browser.** Sign in to the site and save
   the username and password in the browser — afterwards sign-in will
   be filled in automatically.

## How to use it (assistant flow)

1. You tell the assistant which service to use. The assistant (or you)
   opens the site in a browser (sign-in is filled in from the browser)
   and finds the entry by service name (for example, `Gmail`).
2. It presses "Copy" — the password goes to the device clipboard.
3. Whoever pastes (the assistant, or you) first checks that the target
   site or app is the right one — GetPassAi does not check this — then
   clicks the password field and presses Ctrl+V.
4. The app tries to clear the clipboard after 60 seconds or when the tab
   is closed; this is not guaranteed and does not clear Windows clipboard
   history. After pasting, copy something harmless to overwrite the
   password in the clipboard.
5. The assistant **never** presses "Show" and never opens the edit
   form — only "Copy".

## What to check after deploying

- [ ] The site opens over HTTPS; the sign-in / registration / vault
      pages return 200; the API without sign-in returns 401.
- [ ] Registration and sign-in work on the real MySQL database.
- [ ] Adding, searching, copying, editing and deleting an entry.
- [ ] After closing the tab the key is gone and the site asks to sign
      in again.
- [ ] **Paste test**: a copied password pastes
      (Ctrl+V) into the target app's password field.
- [ ] Turn off registration (`ALLOW_REGISTRATION => false`) after
      everyone has registered.

## Requirements

- PHP 8.0+ with PDO and pdo_mysql extensions (standard hosting has them).
- MySQL 5.7+ / MariaDB 10.2+.
- HTTPS (required).
- A modern browser with WebCrypto (Firefox/Chrome).
