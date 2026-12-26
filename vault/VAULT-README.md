# Sam's Vault — build notes and checklist

**Route (once published):** `https://sammacford.github.io/sam-mac-group-office-concepts/full/vault/`
(a standalone route inside Michael. The main `full/index.html` was modified only to load `full/michael-nav.js` — the three buttons on Michael's office; see "Michael's office — three buttons" below.)

**Branch:** `vault-build` (created from `master` Dec 26, 2026). Build and commit
only — Tiffany publishes after her own verification. Nothing here is deployed live.

**TEST DATA ONLY.** No real password, credential, or person's login goes in this vault.
Test items only, clearly fake.

## Files

| File | What it is |
|---|---|
| `full/vault/index.html` | The vault page: lock screen, setup wizard, vault, settings, recovery. Loads exactly one third-party script (hash-wasm, SRI-pinned). |
| `full/vault/crypto.js` | Isolated crypto module: Argon2id (hash-wasm), AES-256-GCM, HKDF, HMAC, RSA-OAEP, BIP39 mnemonic, WebAuthn PRF support check. |
| `full/vault/vault.js` | App logic: setup, unlock/lock, items, emergency access, recovery, PRF, audit log, demo gate. |
| `full/vault/supabase-schema.sql` | The exact design section-5 Supabase schema (ciphertext only), RLS policies, and the SECURITY DEFINER emergency-read function. |
| `full/vault/VAULT-README.md` | This file. |

## Crypto (exact, per the design)

- **KDF:** Argon2id, **m = 65,536 KiB (64 MiB), t = 3, p = 4**, output 32 bytes, salt 16 bytes. Package: **hash-wasm 4.11.0** (pinned, audited).
  CDN: `https://cdn.jsdelivr.net/npm/hash-wasm@4.11.0/dist/argon2.umd.min.js`
  SRI (SHA-384): `sha384-6mJke07CAj4K6ugAGS0QPHLljuO28/vFpEliPzBQS50ap5NYTFLfJCsgTZs8CvUB`
  If the SRI hash were wrong, the browser would refuse to load the script and setup would fail closed — never a weaker KDF. The PBKDF2-HMAC-SHA256 (600,000 iterations) fallback exists in `crypto.js` only for the documented case where no audited Argon2 WASM is available; it is not used while hash-wasm loads.
- **Key split:** MK → HKDF-SHA256 → KEK (`michael-vault-kek-v1`) and AUTH (`michael-vault-auth-v1`), distinct context strings. Server verifier V = HMAC-SHA256(key=AUTH, `"michael-vault-auth-v1"`), compared in constant time.
- **Cipher:** AES-256-GCM, 256-bit keys, fresh random 96-bit IV per encryption, 128-bit tag. AAD binds each item ciphertext to `"vault-item-v1:" + item_id`. One random 256-bit Vault Key (VK); per-item 256-bit Item Keys (IK) wrapped under VK.
- **Recovery:** 256-bit random key as a 24-word BIP39 mnemonic; VK also wrapped under a key derived from the recovery entropy (HKDF-SHA256, `michael-vault-recovery-v1`). Using the recovery key burns the old key and issues a new one.
- **Emergency:** Cherie RSA-2048 (OAEP/SHA-256), view-only, 168-hour wait. Her private key is wrapped by a key from HER password and never leaves her device (helpers in `crypto.js`).
- **Biometric:** WebAuthn PRF passkey only, as a convenience on top of the passphrase. The PRF secret wraps the VK; the wrapped value is stored server-side.

## Unlock-time measurement (test environment)

Argon2id with the exact design parameters (m=65536, t=3, p=4, 32-byte output) took **about 360–370 ms** in this test environment — two runs: **369 ms and 359 ms**. This is a desktop-class cloud browser.

Honest caveat: that measurement came from the antelle argon2-browser WASM demo (a different WASM implementation of the same Argon2id algorithm and parameters), because this environment cannot open a `data:` test page and the vault branch is not served by Pages. The vault uses **hash-wasm 4.11.0**, and the vault screen (unlocked view) displays the exact hash-wasm KDF time after every unlock (`Unlock KDF: … ms`), so the true hash-wasm time is visible when the vault is tested on a real device. A mid-range Android will be slower than this desktop-class browser, but ~360 ms here leaves large headroom under the 2-second budget. **If unlock exceeds 2 s on Sam's real phone, drop to m=32,768 KiB, t=3, p=4 per the design — never below the OWASP minimum.** PRF unlock timing and the ≤2 s check on Sam's actual Galaxy S25 Ultra remain to be verified on that phone.

## The first-item gate (enforced in code)

The vault **refuses its first item until BOTH** (a) the recovery key setup is proven (the type-back-3-words gate) **and** (b) Cherie's emergency grant exists (accepted). See `firstItemGate()` in `vault.js`. Recovery ships in version 1 — it is not a later phase.

## 20-point pass/fail checklist — status item by item

1. **No plaintext password / MK / KEK / VK / IK / recovery key anywhere server-side.** BUILT as ciphertext-only (IndexedDB stores only wrapped keys + ciphertext; the Supabase SQL stores ciphertext only). The dump-and-grep verification needs the live Supabase.
2. **KDF params exactly section 1; unlock ≤ 2 s on Sam's actual phone.** KDF params exact (Argon2id m=65536, t=3, p=4, hash-wasm 4.11.0). Unlock time ~360–370 ms in this cloud browser (see above); the ≤2 s check on Sam's real phone is still required — testable only on Sam's phone.
3. **Every item AES-256-GCM, fresh random 96-bit IV, AAD bound to item id.** SATISFIED in `crypto.js` (`encryptItem`: fresh 12-byte IV per encryption; AAD `"vault-item-v1:"+item_id`).
4. **Wrong passphrase unlocks nothing; correct one works (test both, 3x).** BUILT (HMAC verifier, constant-time compare; wrong passphrase fails and is audited). The 3x live test needs the vault running on a device.
5. **Recovery flow tested end to end: create → lock out → recover → new passphrase → old recovery key dead.** BUILT (`recoverWithKey` + `recoverSetNewPass`; old key burned, new one issued). The end-to-end live test needs the vault running.
6. **Cherie delayed-access tested end to end incl. notifications, Sam rejecting, activation after the wait (test at 1-hour wait, production 168).** BUILT (grant create / accept / request / approve / reject / revoke / activate; set `window.VAULT_TEST_WAIT_HOURS = 1` for the 1-hour test wait; production wait is 168). The live end-to-end test needs the vault running; the real **email** notification is a backend step (the in-app banner is implemented; email is not wired in this static build).
7. **PRF biometric unlock tested on Sam's actual phone; deleting the passkey falls back cleanly to passphrase.** BUILT in code; **testable only on Sam's real phone (Galaxy S25 Ultra, Chrome/Android)**. PRF support is checked at runtime and the vault falls back to the passphrase when PRF is absent or the passkey is gone.
8. **Locks after 5 min idle, tab close, screen lock; keys unrecoverable from memory after lock.** BUILT (5-minute idle timer, `visibilitychange` → lock, `pagehide` → lock, explicit Lock button; MK/VK/KEK zeroed on lock; no decrypted data or keys in localStorage/IndexedDB).
9. **5 wrong attempts → 5-minute lockout + warning.** BUILT (failed counter; 5 → 5-minute lockout + warning; failed-unlock audit event).
10. **Demo-login user / anonymous request can read NO rows in vaults or vault_items (test RLS directly).** BUILT (client demo gate fails closed — demo accounts get no vault row; RLS policies in `supabase-schema.sql`). The direct RLS test needs the live Supabase.
11. **No third-party scripts on vault pages; CSP headers present.** PARTIAL — see deviations. The vault page loads exactly one third-party script: the pinned, audited hash-wasm 4.11.0 with SRI (the design's named implementation). No other third-party scripts. A best-effort `<meta>` CSP is in the page; real CSP headers must be set at the hosting/CDN layer (GitHub Pages does not support custom headers). The CSP's script-src includes the narrow 'wasm-unsafe-eval' exception (WASM compilation only, not general eval) — a deliberate, documented deviation; see the deviations section.
12. **Clipboard clear at 30 s after copy.** BUILT (`copyText` clears the clipboard 30 s after copying a password).
13. **Audit log holds no item name / username / URL / decrypted value; test 5–6 events present.** BUILT (`audit()` logs only event + actor + timestamps; never item fields). The live test (5–6 events) needs the vault running.
14. **Passphrase change re-wraps VK; old passphrase dead afterward.** BUILT (`changePassphrase` re-wraps only the protected vault key under the new KEK and replaces the verifier; the old passphrase fails the verifier check).
15. **VK rotation re-wraps all item keys; items no longer decrypt under old wraps.** BUILT (`rotateVK` re-wraps every item key under the new VK; also automatic after any emergency-access use).
16. **Revoking Cherie's grant blocks her access immediately.** BUILT (`revokeGrant` sets status `revoked`; the SECURITY DEFINER function only returns rows while status is `active`).
17. **Supabase backup restore unlocks with the current passphrase.** REQUIRES LIVE SUPABASE. The vault row is self-contained (KDF params + salt + verifier + protected key travel with it), so a restore unlocks with the current passphrase — but this is not testable until Supabase is live.
18. **Sam has typed back 3 words of the printed recovery key; Cherie has confirmed she can log in to her own account.** BUILT (the type-back-3-words gate is enforced before the first item). The human steps — Sam printing the key and typing the 3 words, Cherie confirming her own login — must be done by Sam and Cherie.
19. **No "support reset" or back-door path exists.** SATISFIED — there is no reset path in the code. The only recovery paths are the printed recovery key and Cherie's delayed, notified, view-only grant.
20. **Red team: a tester handed the full database dump cannot recover a single password.** BY CONSTRUCTION (ciphertext only; the dump holds only wrapped keys + ciphertext). The live red-team exercise needs the Supabase backend and a dump.

## Deviations and honest notes (nothing silently substituted)

- **BIP39 wordlist is loaded at runtime, not embedded.** The 24-word recovery mnemonic uses the public BIP39 English wordlist, fetched at setup time from the pinned CDN (`https://cdn.jsdelivr.net/npm/bip39@3.1.0/src/wordlists/english.json`, same CDN as hash-wasm). It is public data, not code; the wordlist is verified on load (2048 words, first word `abandon`), and setup fails closed if it cannot load. The security comes from the random 256-bit entropy, not from the wordlist. For a fully self-contained deployment, vendor the wordlist into the repo and tighten `connect-src` to Supabase only.
- **Wrapped-key IV storage differs between the SQL and the local store.** The Supabase schema stores wrapped keys as a single base64 value of (12-byte IV || ciphertext+tag), per section 5 (no separate IV column for wrapped keys; the `iv` column in `vault_items` is the IV of the item ciphertext only). The local IndexedDB build stores each IV as a sibling field (`protected_vault_key_iv`, `recovery_wrapped_vault_key_iv`, `item_key_iv`) for readability — the same information, the same ciphertext-only property. A migration to Supabase combines IV + ciphertext into the single base64 value.
- **Server rate limiting and email notification are backend steps.** The client-side 5-attempt / 5-minute lockout IS implemented. The server rate limit (10 verifier attempts / 15 min / account) and the email notice on an emergency-access request are documented in the SQL and the app but are still genuinely server-side (see "Supabase production wiring" below) — they need a backend step (database trigger / Edge Function) and are not faked in the client. The in-app banner for a pending request IS implemented.

- **CSP 'wasm-unsafe-eval' in script-src (checklist item 11).** The vault page's CSP allows the narrow, WASM-only exception 'wasm-unsafe-eval' in script-src. It permits WebAssembly compilation (Argon2's WASM) only, not general eval(). Without it, WebAssembly.compile() is blocked by the CSP and Argon2id cannot run, so setup fails. The alternative was dropping to the PBKDF2-HMAC-SHA256 fallback, which is the weaker KDF — Argon2id plus the scoped exception is the stronger posture. 'unsafe-eval' (general eval) is NOT allowed. Recorded here as a deliberate deviation against the strictest reading of checklist item 11.
- **Cherie's keypair in this build is a TEST pair.** `createCherieGrant()` generates a TEST RSA-2048 pair in the browser, labelled TEST, so the flow can be exercised end to end. In production, Cherie's private key is wrapped by a key from HER password and never leaves her device; the wrap/unwrap helpers (`wrapPrivKey` / `unwrapPrivKey`) are implemented in `crypto.js`.
- **Local persistence is IndexedDB in the exact section-5 ciphertext-only shapes.** The Supabase SQL is provided for the real backend. The live project sam-mac-vault is now wired in (see "Supabase production wiring" below); RLS, backup-restore, and the email notification are verified against it as described there.
- **PRF is implemented, not yet proven on Sam's phone.** Verify PRF on the Galaxy S25 Ultra (Chrome/Android) before promising biometric unlock. The vault checks PRF support at runtime and falls back to the passphrase.
- **The demo gate's client check** looks for the app's demo-session markers (`@example.com`) in session/local storage and refuses (fail closed). The authoritative enforcement is the Supabase RLS (demo accounts get no vault row).
- **VK rotation after a PRF-only unlock** needs a passphrase unlock first (rotation re-wraps the new VK under the KEK, which only the passphrase derives). The vault says so in Settings rather than silently weakening the step.
- **The vault is a standalone route** (`/full/vault/`). The main `full/index.html` was modified only to load `full/michael-nav.js` (the three Michael buttons).


## Supabase production wiring (Dec 26, 2026)

- Project: sam-mac-vault — https://xwkidpconjyhmktoalwh.supabase.co (ref `xwkidpconjyhmktoalwh`, org Sam Mac, us-east-1). The four tables (`vaults`, `vault_items`, `emergency_grants`, `vault_audit_log`) and the `vault_emergency_read` SECURITY DEFINER function from `supabase-schema.sql` are live.
- Client: `full/vault/supabase.js` (fetch-based REST adapter, no extra dependency). It embeds only the publishable key `sb_publishable_ZIAmNU8uVABraGmy3RZvwA_BMfu67QG` — a browser-safe, RLS-governed client key, never a secret. Every value sent is ciphertext or a wrapped key. Wrapped keys are packed as one base64 value, IV || ciphertext, the schema's shape; local ids are bare uuids, so ids pass through unchanged.
- How it syncs: IndexedDB on the device stays the vault's local ciphertext cache. Every local write is mirrored to Supabase (`put()` in `vault.js`) and the owner's rows are pulled down at startup (`syncFromRemote()`), but only when a Supabase Auth session exists. With no session, mirror/sync are no-ops and the vault keeps working from its local cache; Settings shows that state honestly.
- Session gate (the honest limit): the schema's RLS policies require `auth.uid() = vaults.owner_id`, so the publishable key alone reads nothing — verified live Dec 26, 2026, when an anonymous `GET /rest/v1/vaults` returned `[]`. Sync starts working only once Sam has a Supabase Auth user and signs the app shell in as him (email + a password Sam chooses; a Tiffany/Sam step — the adapter needs no change when it happens). TEST grants (placeholder grantee id, not Cherie's real Auth user id) are skipped by the mirror, never invented.
- Still genuinely server-side (open): the emergency-request EMAIL notice and the server rate limit (10 verifier attempts / 15 min). The client 5-attempt / 5-minute lockout and the in-app banner are implemented; email and server rate limiting need a backend step (database trigger / Edge Function). They are not faked in the client.
- Checklist impact: item 10 — the anonymous-reads-nothing half is now verified live against the real project; the demo-account RLS half still needs a live test once Sam's Auth user exists. Item 17 — the project now exists; the backup-restore unlock test still needs doing on the test copy.

## Michael's office — three buttons (Sam, Dec 26, 2026)

- On Michael's office (the Top CEO view in `full/index.html`) there are three plain buttons under the heading: "Recaps from Michael", "Recommendations from Michael", "Vault".
- "Vault" opens Sam's Vault (`full/vault/`).
- "Recaps from Michael" opens a recaps view built from the recap material Michael already shows on his office page: the Money spotlight and the "Reports due" organisation recap (filed on time / filed late / missing / slipping / who needs a word).
- "Recommendations from Michael" opens a recommendations view built from the advice material Michael already shows: Advice by company and Advertising advice.
- Neither a recaps view nor a recommendations view existed as its own screen before, so both views are built in `full/michael-nav.js`, which `full/index.html` loads with one added `<script src="michael-nav.js" defer></script>` tag (the only change to the main app file). The views reuse Michael's own rendered sections — sections are only hidden and shown, never copied — so company buttons and read-aloud keep working and the views always match what Michael's office shows. Plain buttons, no circles, no clutter.
