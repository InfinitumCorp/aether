-- ÆTHER registry: close the check-then-insert races in certificate issuance.
--
-- `aether_record_certificate` checked that the device was not revoked and that the CA was not
-- retired, then inserted. Under READ COMMITTED a concurrent `aether_revoke_device` or
-- `aether_retire_ca` could commit between the check and the insert, so a certificate could be
-- issued to a device that had just been revoked, or by a CA that had just been retired.
--
-- The fix takes the same row locks the revoke and retire paths take:
--   * the CA row is locked FOR SHARE, which conflicts with the UPDATE in `aether_retire_ca`;
--   * the device row is locked by the upsert, which conflicts with the UPDATE in
--     `aether_revoke_device`. The revoked_at value is read from that locked row, not from an
--     earlier snapshot.
-- Either the revoke/retire commits first and issuance is refused, or issuance commits first and
-- the revoke/retire then sees and revokes the new certificate. The function's other behaviour
-- (argument order, return value, error code P0001, refusal messages) is unchanged.

create or replace function public.aether_record_certificate(
  p_serial text,
  p_ca_key_id text,
  p_device_key_hex text,
  p_label text,
  p_profile text,
  p_not_before_ms bigint,
  p_not_after_ms bigint,
  p_certificate_hex text
)
returns uuid
language plpgsql
security invoker
set search_path = ''
as $$
declare
  dk          bytea := decode(p_device_key_hex, 'hex');
  dev         uuid;
  dev_revoked timestamptz;
  ca_retired  timestamptz;
begin
  -- Lock the CA row against a concurrent retire, then read its state.
  select ca.retired_at into ca_retired
    from aether.certificate_authorities ca
   where ca.key_id = p_ca_key_id
     for share;
  if ca_retired is not null then
    raise exception 'certificate authority is retired and cannot issue certificates' using errcode = 'P0001';
  end if;

  -- Upsert locks the device row against a concurrent revoke and returns its current state.
  insert into aether.devices (public_key, label)
  values (dk, p_label)
  on conflict (public_key) do update set label = excluded.label
  returning id, revoked_at into dev, dev_revoked;

  if dev_revoked is not null then
    raise exception 'device is revoked and cannot be issued a certificate' using errcode = 'P0001';
  end if;

  insert into aether.device_certificates
    (serial, ca_key_id, device_id, device_key, label, profile, not_before, not_after, certificate)
  values (
    p_serial, p_ca_key_id, dev, dk, p_label, p_profile,
    to_timestamp(p_not_before_ms / 1000.0), to_timestamp(p_not_after_ms / 1000.0),
    decode(p_certificate_hex, 'hex')
  );
  return dev;
end;
$$;

revoke all on function
  public.aether_record_certificate(text, text, text, text, text, bigint, bigint, text)
from public, anon, authenticated;

grant execute on function
  public.aether_record_certificate(text, text, text, text, text, bigint, bigint, text)
to service_role;
