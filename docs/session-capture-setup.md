# Session capture — one-time setup (for a real engagement)

This is what you (the human) set up once so `browser-mcp`'s session-capture
tools work during a real authenticated engagement. The agent cannot do these
steps for you: logging in is yours by design, and the mailbox password is yours.

See the spec `docs/superpowers/specs/2026-11-13-session-capture-design.md` for
the why.

## 1. Register your test accounts (the roster / allowlist)

```bash
mkdir -p ~/.config/huntmcp
cp mcp-servers/test-identities.example.yaml ~/.config/huntmcp/test-identities.yaml
# edit it: your labels, notes, and a DEDICATED profile_dir per identity
```

- `profile_dir` must be a dedicated dir (the example uses
  `~/.config/huntmcp/browser-profiles/<label>`), never your real Chrome
  profile. `start_capture` refuses the OS-default profile in code, so your
  personal/company account can never be opened by mistake.
- `start_capture` refuses any label not in this file (allowlist).

## 2. (Optional) Mailbox for OTP / verification / magic-link — READ-ONLY

Only for an identity that needs email codes. Add a `mailbox:` block (see the
example). The password is **never** written in the roster — point `password_cmd`
at your password manager so the secret stays encrypted and is read just-in-time:

```bash
# One-time: store each Gmail App Password in `pass` (GPG-encrypted).
# (Gmail/Google Workspace needs an App Password with IMAP enabled, not the login password.)
gpg --full-generate-key                 # only if you have no GPG key yet
pass init "<your-gpg-id-or-email>"       # initialise the store once
pass insert huntmcp/mail/22bcs           # paste the app password (hidden)
```

Then in the roster: `password_cmd: "pass show huntmcp/mail/22bcs"`. Any locker
works the same way — `secret-tool lookup ...`, `op read ...` (1Password),
`bw get password ...` (Bitwarden). This beats `.bashrc`/env vars: nothing in
plaintext on disk, nothing in your shell env or history, unlocked once per login,
and no re-entry. (A plain `password_env: NAME` is still supported if you prefer.)

This path only ever READS mail (IMAP). It never sends anything; it imports no
SMTP sending library. Report emails stay manual — you send them.

## 3. Log in to each profile once (captures the session)

For each identity, the agent calls `start_capture(identity_label, login_url)`,
which opens a REAL visible window. You then:

1. Log in by hand in that window (password / captcha / 2FA / SSO — and Google
   SSO once, which the dedicated profile reuses next time).
2. If an OTP/verification email is needed and the mailbox is configured, the
   agent can `apply_pending_otp(label)` / `open_pending_magic_link(label, host)`
   to read it and fill it in for you (read-only; the code is never shown in chat).
   **Auto-login (optional):** give the identity a `password_ref:
   pass:huntmcp/<label>` in the roster (`pass insert huntmcp/<label>`). The
   agent then logs in itself in that window with `observe`/`act`;
   `act(..., action="type", secret_ref="password")` types the password from
   `pass` only into an `<input type=password>` on the identity's login host
   (the `login_url` host, or the roster's `login_url` / `login_hosts`). The
   value never reaches the agent, a log or a summary. CAPTCHA and 2FA stay yours
   (the agent pauses and notifies you). The window has the identity's own theme
   colour and profile name, so two accounts' windows are never mixed up.
   **Self-provisioning (Phase B):** to let the agent create a test account
   itself, add the roster entry with `expected_email` set to an alias of a
   shared test mailbox (e.g. `base+b@your-domain`; the mailbox block can be
   the same for every alias) and `password_ref: pass:huntmcp/<label>`. If
   that `pass` entry does not exist, `provision_identity` runs
   `pass generate` for it (the value is never shown). Only mail addressed to
   that exact alias and newer than the sign-up is used. `imap_tls: false`
   (with `imap_port`) is accepted only for a loopback `imap_host` (a local
   test stub).
3. **Saving.** If the roster gives the identity `expected_email` (or
   `expected_user_id`), or `capture_verify.expect.<label>` is set, AND
   `capture_verify.whoami_url` is configured, `finish_capture` saves by itself
   as soon as whoami answers as that account (`saved_by: identity_match`).
   Otherwise (or on a mismatch) in your OWN terminal, run the exact command
   `start_capture` printed:
   ```bash
   scripts/confirm-capture.sh <slug> <label> <fingerprint>
   ```
   (This is the human gate — the agent cannot do this step.) You do not need
   to tell the agent you ran it: the agent calls `finish_capture(label)` right
   after `start_capture`, and it waits (up to `wait_s`, default 120 s) for this
   confirmation, then captures straight away. With two identities, two windows
   open and each one waits for its own confirmation.
4. `finish_capture` then **verifies** the session before saving it:
   - something was captured at all (in-scope cookies or a bearer);
   - `whoami_url` (argument, or `capture_verify.whoami_url`) answers 2xx —
     redirects are not followed, so a bounce to the login page fails;
   - every `capture_verify.auth_cookie_names` cookie is present;
   - the identity matches `capture_verify.expect.<label>` (e.g. the email), which
     catches "Google SSO sign-up and email sign-up made two accounts".

   On success it writes the scoped identity to
   `data/engagements/<slug>/secrets/identities.json` (0600) and a reusable
   `session_file`. On failure it saves **nothing** and leaves the window open:
   fix the login there and the agent calls `finish_capture` again
   (`save_unverified=True` keeps it anyway, marked `verified: false`).

   The summary has a completeness line, e.g. `session cookie present: yes
   (configured); bearer: no; whoami: ok (HTTP 200); identity: match`, plus
   `scope_warnings` for login hosts that are not in scope (cookies set there
   are not saved; `start_capture` already warns when the window lands on one).
   The agent only ever sees names, yes/no and status codes — never a
   cookie/token value. **Never paste cookie or token values into the chat.**
5. The window stays open after a successful save, so you can keep using it.
   The agent closes it with `close_capture(label)`. While it is open, silent
   renewal (`refresh_session` / keep-alive) re-saves the session from that
   window (layer `capture_window`, after a whoami check) — the app keeps its
   own session fresh there. If you close the window yourself (or
   Chrome crashes), the next `start_capture` simply opens a fresh one.
   While keep-alive runs it also checks every open, saved window every ~5 min
   (whoami with the window's own cookies); a window that is logged out sends
   one desktop notification, and `session_health` shows `window:
   logged_in / logged_out`.

Optional per-engagement config in `engagement.yaml`:

```yaml
capture_verify:
  whoami_url: https://app.example.com/api/me
  auth_cookie_names: [session_id]
  whoami_fields:            # dotted paths, only when the built-in mapping misses
    user_id: data.personUuid
    org: data.companyUuid
  expect:
    alice: {email: alice+bb@example.com}
    bob: {org: "1234"}
```

## 4. Requirements

- A real display on the machine running the MCP server (the login window is
  visible). On a headless box the capture cannot show a window — run it from
  your own machine's session.
- A system Chrome/Chromium (auto-detected), or set `HUNTMCP_CHROME_PATH` to the
  binary. If Playwright's own browser revision drifts, you get a clear "run
  `playwright install chromium`" message instead of a cryptic failure.
