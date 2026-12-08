-- ÆTHER registry: revoking a key that was never enrolled must still block it.
--
-- `aether_revoke_device` only updated an existing `aether.devices` row. A key revoked before
-- any certificate was issued for it had no row, so the revoke recorded nothing and a later
-- `aether_record_certificate` for that key succeeded. This migration makes the revoke create
-- the device row with `revoked_at` set when it does not exist yet. Issuance then reads the
-- revoked state from that row and refuses, as it does for an enrolled device.
--
-- The return value is unchanged: the number of certificates newly marked revoked.
-- Signature, grants and error behaviour are unchanged.

create or replace function public.aether_revoke_device(p_public_key_hex text, p_reason text default null)
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  dk      bytea := decode(p_public_key_hex, 'hex');
  revoked integer;
begin
  -- Record the revocation on the key, whether or not it was ever enrolled. The conflict branch
  -- keeps the first revocation time and locks the row against a concurrent issuance.
  insert into aether.devices (public_key, label, revoked_at)
  values (dk, 'revoked before enrolment', now())
  on conflict (public_key) do update set revoked_at = coalesce(aether.devices.revoked_at, now());

  update aether.device_certificates
     set revoked_at = now(), revoke_reason = coalesce(p_reason, 'device revoked')
   where device_key = dk and revoked_at is null;
  get diagnostics revoked = row_count;
  return revoked;
end;
$$;
