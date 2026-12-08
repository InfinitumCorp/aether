-- ÆTHER key directory: public key bundles for end-to-end encrypted messages.
--
-- A bundle is one device's PUBLIC keys: X448 (56 bytes), ML-KEM-1024 encapsulation key (1568
-- bytes) and Ed25519 signing key (32 bytes), plus the bundle fingerprint (SHA-512 of the
-- X448 and ML-KEM keys, computed by the client). The server stores no private key and never
-- sees a message key or plaintext. Bundles are keyed by an opaque subject string. The subject
-- is the Cumulus ID subject once the Cumulus ID contract is in place; until then the caller
-- supplies it.
--
-- RLS is on with no client policies. Only service_role reads or writes, through the RPCs below.

create table aether.key_bundles (
  fingerprint   bytea primary key check (octet_length(fingerprint) = 64),          -- SHA-512
  subject       text not null check (char_length(subject) between 1 and 128),
  x448_public   bytea not null check (octet_length(x448_public) = 56),
  kem_public    bytea not null check (octet_length(kem_public) = 1568),           -- ML-KEM-1024 ek
  sign_public   bytea not null check (octet_length(sign_public) = 32),            -- Ed25519
  published_at  timestamptz not null default now(),
  revoked_at    timestamptz,
  revoke_reason text check (revoke_reason is null or char_length(revoke_reason) <= 200)
);

create index key_bundles_subject_idx on aether.key_bundles (subject);

alter table aether.key_bundles enable row level security;
revoke all on aether.key_bundles from anon, authenticated;
grant select, insert, update on aether.key_bundles to service_role;

create or replace function public.aether_publish_key_bundle(
  p_subject text,
  p_fingerprint_hex text,
  p_x448_hex text,
  p_kem_hex text,
  p_sign_hex text
)
returns text
language plpgsql
security invoker
set search_path = ''
as $$
declare
  fp bytea := decode(p_fingerprint_hex, 'hex');
begin
  -- A revoked bundle stays revoked: publishing it again, even with the same keys, is refused.
  if exists (select 1 from aether.key_bundles b where b.fingerprint = fp and b.revoked_at is not null) then
    raise exception 'fingerprint is revoked' using errcode = 'P0001';
  end if;
  -- Re-publishing the same bundle is a no-op; a different bundle with the same fingerprint is
  -- refused, so a fingerprint can never be re-pointed at other keys.
  insert into aether.key_bundles (fingerprint, subject, x448_public, kem_public, sign_public)
  values (fp, p_subject, decode(p_x448_hex, 'hex'), decode(p_kem_hex, 'hex'), decode(p_sign_hex, 'hex'))
  on conflict (fingerprint) do nothing;
  if not exists (
    select 1 from aether.key_bundles b
     where b.fingerprint = fp and b.subject = p_subject
       and b.x448_public = decode(p_x448_hex, 'hex')
       and b.kem_public = decode(p_kem_hex, 'hex')
       and b.sign_public = decode(p_sign_hex, 'hex')
  ) then
    raise exception 'fingerprint already published with different keys' using errcode = 'P0001';
  end if;
  return p_fingerprint_hex;
end;
$$;

create or replace function public.aether_fetch_key_bundles(p_subject text)
returns table (fingerprint_hex text, x448_hex text, kem_hex text, sign_hex text, published_at timestamptz)
language sql
stable
security invoker
set search_path = ''
as $$
  select encode(b.fingerprint, 'hex'), encode(b.x448_public, 'hex'), encode(b.kem_public, 'hex'),
         encode(b.sign_public, 'hex'), b.published_at
    from aether.key_bundles b
   where b.subject = p_subject and b.revoked_at is null
   order by b.published_at, b.fingerprint;
$$;

create or replace function public.aether_revoke_key_bundle(p_fingerprint_hex text, p_reason text default null)
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  n integer;
begin
  update aether.key_bundles
     set revoked_at = coalesce(revoked_at, now()), revoke_reason = coalesce(p_reason, 'revoked')
   where fingerprint = decode(p_fingerprint_hex, 'hex') and revoked_at is null;
  get diagnostics n = row_count;
  return n;
end;
$$;

revoke all on function
  public.aether_publish_key_bundle(text, text, text, text, text),
  public.aether_fetch_key_bundles(text),
  public.aether_revoke_key_bundle(text, text)
from public, anon, authenticated;

grant execute on function
  public.aether_publish_key_bundle(text, text, text, text, text),
  public.aether_fetch_key_bundles(text),
  public.aether_revoke_key_bundle(text, text)
to service_role;
