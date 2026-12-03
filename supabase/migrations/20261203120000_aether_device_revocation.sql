-- ÆTHER device revocation: a revoked device must stop every certificate it holds.
--
-- Before this migration, `aether.devices.revoked_at` was never read by the registry. An
-- administrator who revoked a device row saw its certificates still report 'valid'. This
-- migration makes the registry the single answer:
--   * aether_certificate_status reports 'revoked' when the certificate's device is revoked;
--   * aether_revoke_device revokes a device and every certificate bound to its key;
--   * aether_record_certificate refuses to issue a certificate for a revoked device;
--   * aether_retire_ca stops a certificate authority issuing anything new (its existing
--     certificates stay as they are), and aether_record_certificate refuses a retired CA.
-- The status columns and status values are unchanged, so `aether-ca status` keeps working.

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
  update aether.devices
     set revoked_at = coalesce(revoked_at, now())
   where public_key = dk;

  update aether.device_certificates
     set revoked_at = now(), revoke_reason = coalesce(p_reason, 'device revoked')
   where device_key = dk and revoked_at is null;
  get diagnostics revoked = row_count;
  return revoked;
end;
$$;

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
  dk  bytea := decode(p_device_key_hex, 'hex');
  dev uuid;
begin
  if exists (select 1 from aether.devices d where d.public_key = dk and d.revoked_at is not null) then
    raise exception 'device is revoked and cannot be issued a certificate' using errcode = 'P0001';
  end if;
  if exists (select 1 from aether.certificate_authorities ca where ca.key_id = p_ca_key_id and ca.retired_at is not null) then
    raise exception 'certificate authority is retired and cannot issue certificates' using errcode = 'P0001';
  end if;

  insert into aether.devices (public_key, label)
  values (dk, p_label)
  on conflict (public_key) do update set label = excluded.label
  returning id into dev;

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

create or replace function public.aether_certificate_status(p_serial text)
returns table (status text, label text, profile text, not_after timestamptz, revoked_at timestamptz, revoke_reason text)
language sql
stable
security invoker
set search_path = ''
as $$
  select case
           when c.serial is null then 'unknown'
           when c.revoked_at is not null then 'revoked'
           when exists (select 1 from aether.devices d where d.public_key = c.device_key and d.revoked_at is not null) then 'revoked'
           when c.not_after < now() then 'expired'
           else 'valid'
         end,
         c.label, c.profile, c.not_after,
         coalesce(c.revoked_at, (select min(d.revoked_at) from aether.devices d where d.public_key = c.device_key)),
         coalesce(c.revoke_reason, case when c.serial is not null and c.revoked_at is null
                                        and exists (select 1 from aether.devices d where d.public_key = c.device_key and d.revoked_at is not null)
                                        then 'device revoked' end)
    from (select 1) one
    left join aether.device_certificates c on c.serial = p_serial;
$$;

-- Retires a certificate authority: it can issue nothing new. Returns false if the key id is
-- unknown or the CA is already retired. Existing certificates are not touched.
create or replace function public.aether_retire_ca(p_key_id text)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
begin
  update aether.certificate_authorities
     set retired_at = now()
   where key_id = p_key_id and retired_at is null;
  return found;
end;
$$;

revoke all on function
  public.aether_revoke_device(text, text),
  public.aether_record_certificate(text, text, text, text, text, bigint, bigint, text),
  public.aether_certificate_status(text),
  public.aether_retire_ca(text)
from public, anon, authenticated;

grant execute on function
  public.aether_revoke_device(text, text),
  public.aether_record_certificate(text, text, text, text, text, bigint, bigint, text),
  public.aether_certificate_status(text),
  public.aether_retire_ca(text)
to service_role;
