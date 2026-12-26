-- Sam's Vault — Supabase schema (design section 5). Ciphertext only.
-- The server NEVER holds: master passphrase, MK, KEK, unwrapped VK/IKs,
-- item plaintext, recovery key, Cherie's RSA private key.
-- Supabase Auth is only for the app shell; the vault has its own verifier.
-- Demo accounts get NO vault row (fail closed).
--
-- Wrapped-key values are base64 of (12-byte IV || ciphertext+tag) — the
-- IV is prepended, so no separate IV column is needed for wrapped keys.
-- The `iv` column in vault_items is the IV of the ITEM ciphertext only.
-- (The local IndexedDB build in this repo stores each IV as a sibling
-- field for readability — same information, same ciphertext-only shapes.)
--
-- prf_wrapped_vault_key is the section-3 WebAuthn PRF wrap (VK wrapped
-- under the PRF secret, stored server-side). It is nullable; the
-- passphrase and recovery key are the primary unlock paths.

create extension if not exists pgcrypto;

-- vaults ---------------------------------------------------------------------
create table if not exists public.vaults (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  kdf_name text not null default 'argon2id',
  kdf_params jsonb not null default '{"m":65536,"t":3,"p":4,"version":19}',
  kdf_salt text not null,              -- base64, 16 bytes
  auth_verifier text not null,         -- base64, HMAC-SHA256(key=AUTH, "michael-vault-auth-v1")
  protected_vault_key text not null,   -- base64(IV || VK encrypted under KEK, AES-256-GCM)
  recovery_wrapped_vault_key text,     -- base64(IV || VK wrapped under the recovery key); nullable
  prf_wrapped_vault_key text,          -- base64(IV || VK wrapped under the PRF secret); nullable
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  kdf_version int not null default 1
);

-- vault_items ----------------------------------------------------------------
-- Plaintext metadata: NONE except item id + created/updated timestamps.
-- The item blob (name, username, password, URL, notes, TOTP secret,
-- custom fields) is one JSON blob encrypted under a fresh per-item key;
-- the item key is wrapped under the VK. AAD binds the ciphertext to the
-- item id + version: "vault-item-v1:" + item_id.
create table if not exists public.vault_items (
  id uuid primary key default gen_random_uuid(),
  vault_id uuid not null references public.vaults(id) on delete cascade,
  item_key_wrapped text not null,      -- base64(IV || item key wrapped under VK, AES-256-GCM)
  ciphertext text not null,            -- base64, item blob encrypted under the item key
  iv text not null,                    -- base64, 96-bit IV of the item ciphertext
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  deleted_at timestamptz              -- soft delete; hard purge after 30 days
);
create index if not exists vault_items_vault_id_idx on public.vault_items(vault_id);
create index if not exists vault_items_vault_id_deleted_idx on public.vault_items(vault_id, deleted_at);

-- emergency_grants -----------------------------------------------------------
-- Cherie's delayed access, VIEW-ONLY. access_level is always "view".
-- wait_hours is 168 (7 days) in production. Grants lapse if not
-- re-confirmed every 12 months (enforce in the app / a scheduled job).
create table if not exists public.emergency_grants (
  id uuid primary key default gen_random_uuid(),
  vault_id uuid not null references public.vaults(id) on delete cascade,
  grantee_user_id uuid not null references auth.users(id) on delete cascade,
  grantee_rsa_pubkey text not null,   -- base64 SPKI (RSA-2048, OAEP/SHA-256)
  wrapped_vault_key text not null,    -- base64, VK encrypted under Cherie's RSA public key
  access_level text not null default 'view' check (access_level = 'view'),
  wait_hours int not null default 168,
  status text not null default 'invited'
    check (status in ('invited','accepted','requested','active','rejected','revoked')),
  requested_at timestamptz,
  auto_approve_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists emergency_grants_vault_id_idx on public.emergency_grants(vault_id);
create index if not exists emergency_grants_grantee_idx on public.emergency_grants(grantee_user_id);

-- vault_audit_log (insert-only) ------------------------------------------------
-- NEVER log item names, usernames, URLs, or any decrypted value.
-- Events: failed unlock (count/time/IP), emergency requested/approved/
-- rejected/activated, passphrase changed, recovery used, VK rotated,
-- item created/updated/deleted (metadata only).
create table if not exists public.vault_audit_log (
  id uuid primary key default gen_random_uuid(),
  vault_id uuid references public.vaults(id) on delete set null,
  actor text not null,
  event text not null,
  ip inet,
  created_at timestamptz not null default now()
);
create index if not exists vault_audit_log_vault_id_idx on public.vault_audit_log(vault_id, created_at);

-- Row Level Security -----------------------------------------------------------
-- Supabase Auth is only for the app shell. The vault has its own verifier;
-- the app checks the verifier on unlock (HMAC, constant-time compare).
-- Demo accounts get NO vault row: never create a vault for a demo user,
-- and the policies below only ever match the vault's real owner.
alter table public.vaults enable row level security;
alter table public.vault_items enable row level security;
alter table public.emergency_grants enable row level security;
alter table public.vault_audit_log enable row level security;

-- vaults: the owner (and only the owner) reads/writes their own vault row.
create policy "vault owner only" on public.vaults
  for all using (auth.uid() = owner_id) with check (auth.uid() = owner_id);

-- vault_items: only through a vault the caller owns.
create policy "vault items owner only" on public.vault_items
  for all using (
    exists (select 1 from public.vaults v where v.id = vault_items.vault_id and v.owner_id = auth.uid())
  ) with check (
    exists (select 1 from public.vaults v where v.id = vault_items.vault_id and v.owner_id = auth.uid())
  );

-- emergency_grants: the vault owner manages grants; the grantee has NO
-- direct SELECT on this table (and none on vaults/vault_items). The
-- grantee reads only through the SECURITY DEFINER function below, and
-- only while the grant status is 'active'.
create policy "grants owner only" on public.emergency_grants
  for all using (
    exists (select 1 from public.vaults v where v.id = emergency_grants.vault_id and v.owner_id = auth.uid())
  ) with check (
    exists (select 1 from public.vaults v where v.id = emergency_grants.vault_id and v.owner_id = auth.uid())
  );

-- vault_audit_log: insert-only. The owner may insert and read their own
-- vault's events; nobody may update or delete.
create policy "audit insert owner" on public.vault_audit_log
  for insert with check (
    vault_id is null or exists (select 1 from public.vaults v where v.id = vault_audit_log.vault_id and v.owner_id = auth.uid())
  );
create policy "audit select owner" on public.vault_audit_log
  for select using (
    vault_id is null or exists (select 1 from public.vaults v where v.id = vault_audit_log.vault_id and v.owner_id = auth.uid())
  );
-- No update / delete policy on vault_audit_log: updates and deletes are denied.

-- Emergency reads (grantee, SECURITY DEFINER) ---------------------------------
-- The grantee NEVER gets a direct SELECT on vaults or vault_items.
-- This function checks the grant status = 'active' and returns only the
-- wrapped vault key + the ciphertext rows (no plaintext, no item keys).
-- The grantee's client decrypts the VK with her RSA private key, then
-- unwraps each item key and decrypts each blob on her device.
create or replace function public.vault_emergency_read(p_grant_id uuid)
returns table (wrapped_vault_key text, item_id uuid, item_key_wrapped text, ciphertext text, iv text, item_created_at timestamptz, item_updated_at timestamptz)
language sql security definer stable as $$
  select g.wrapped_vault_key, i.id, i.item_key_wrapped, i.ciphertext, i.iv, i.created_at, i.updated_at
  from public.emergency_grants g
  join public.vault_items i on i.vault_id = g.vault_id
  where g.id = p_grant_id
    and g.grantee_user_id = auth.uid()
    and g.status = 'active'
    and i.deleted_at is null;
$$;

-- Soft-deleted items: hard purge after 30 days (run on a schedule). ---------
create or replace function public.vault_purge_deleted()
returns int language sql security definer as $$
  delete from public.vault_items where deleted_at is not null and deleted_at < now() - interval '30 days';
  select 1;
$$;

-- Notes ------------------------------------------------------------------------
-- * TLS 1.2+, HSTS. No vault data in URLs. Backups contain ciphertext only.
-- * Server rate limit (enforce at the edge / in the app): 10 verifier
--   attempts per 15 minutes per account; 5 wrong attempts -> 5-minute
--   lockout + warning on the client.
-- * Raise KDF params on the next successful unlock when kdf_version
--   increases (see vaults.kdf_version / kdf_params).
-- * After any emergency-access activation, rotate the VK at Sam's next
--   unlock, void the old grant, and write a vault_key_rotated audit event.
