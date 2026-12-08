-- ÆTHER key directory: bind the Ed25519 signing key into the bundle fingerprint.
--
-- Migration 20261203170000 bound the fingerprint to the X448 and ML-KEM keys only, so the directory
-- could swap the Ed25519 signing key under an unchanged fingerprint. This version covers all three
-- keys, exactly as core/src/bundle.rs derives the fingerprint:
--
--   fingerprint = SHA-512("AETHER-BUNDLE-v2" || x448[56] || ml_kem_1024_ek[1568] || ed25519[32])
--
-- The function keeps its signature and rules (revoked stays revoked; a fingerprint is never
-- re-pointed at other keys). Existing rows are not rewritten: the directory has no live project yet
-- and this branch has not been applied anywhere, so no bundle carries the old formula in production.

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
  x448 bytea := decode(p_x448_hex, 'hex');
  kem bytea := decode(p_kem_hex, 'hex');
  sign bytea := decode(p_sign_hex, 'hex');
begin
  -- Lengths first, so a malformed bundle is refused before anything is hashed.
  if octet_length(x448) <> 56 or octet_length(kem) <> 1568 or octet_length(sign) <> 32 then
    raise exception 'bundle key has the wrong length' using errcode = 'P0001';
  end if;
  -- The fingerprint must cover the domain label and all three keys, exactly as the client derives it.
  if fp is distinct from sha512(convert_to('AETHER-BUNDLE-v2', 'UTF8') || x448 || kem || sign) then
    raise exception 'fingerprint does not match the keys' using errcode = 'P0001';
  end if;
  -- A revoked bundle stays revoked: publishing it again, even with the same keys, is refused.
  if exists (select 1 from aether.key_bundles b where b.fingerprint = fp and b.revoked_at is not null) then
    raise exception 'fingerprint is revoked' using errcode = 'P0001';
  end if;
  -- Re-publishing the same bundle is a no-op; a different bundle with the same fingerprint is
  -- refused, so a fingerprint can never be re-pointed at other keys.
  insert into aether.key_bundles (fingerprint, subject, x448_public, kem_public, sign_public)
  values (fp, p_subject, x448, kem, sign)
  on conflict (fingerprint) do nothing;
  if not exists (
    select 1 from aether.key_bundles b
     where b.fingerprint = fp and b.subject = p_subject
       and b.x448_public = x448
       and b.kem_public = kem
       and b.sign_public = sign
  ) then
    raise exception 'fingerprint already published with different keys' using errcode = 'P0001';
  end if;
  return p_fingerprint_hex;
end;
$$;

revoke all on function public.aether_publish_key_bundle(text, text, text, text, text) from public, anon, authenticated;
grant execute on function public.aether_publish_key_bundle(text, text, text, text, text) to service_role;
