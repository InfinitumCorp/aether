-- ÆTHER key directory: bind each bundle's fingerprint to its keys.
--
-- The bundle fingerprint is the routing id for the relay and the id a contact is pinned by. The
-- client derives it as SHA-512 over the hybrid public key wire form (X448 || ML-KEM-1024
-- encapsulation key; see core/src/hybrid.rs `HybridPublic::fingerprint`). Until this migration the
-- database stored whatever fingerprint the caller sent, so a caller could publish keys under a
-- fingerprint that does not belong to them. This version of aether_publish_key_bundle refuses any
-- bundle whose fingerprint is not SHA-512(x448 || kem).
--
-- Not covered here: the Ed25519 signing key is stored but is not part of the fingerprint. Binding it
-- needs a fingerprint over all three keys, which is a client protocol change (open item in
-- docs/PROGRESS.md).
--
-- The function keeps the same signature and its existing rules (revoked stays revoked; a
-- fingerprint is never re-pointed at other keys).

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
  -- The fingerprint must be SHA-512 over the X448 and ML-KEM public keys, exactly as the client derives it.
  if fp is distinct from sha512(x448 || kem) then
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
