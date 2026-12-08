-- ÆTHER message relay: a ciphertext-only mailbox for end-to-end encrypted messages.
--
-- The relay stores opaque envelopes. An envelope is an `aether-msg-v2` message (hybrid X448 +
-- ML-KEM-1024 capsule, AES-256-GCM then ChaCha20-Poly1305 body, Ed25519 signature) produced and
-- checked on the devices. The server never sees a key, a plaintext or a sender proof: it keeps
-- the bytes, hands them to the recipient and forgets them once they are acknowledged or expired.
--
-- Routing uses bundle fingerprints (SHA-512 of the public keys, see aether.key_bundles), not
-- names or phone numbers. Callers are the backend only (service_role). Recipient authentication
-- (Cumulus ID) happens in front of these functions; this migration does not trust a client.
--
-- A message is not deleted by fetch. It is deleted when the recipient acknowledges it, or it
-- expires after 14 days, so a crash between fetch and display loses nothing.

create table aether.envelopes (
  id            bigint generated always as identity primary key,
  recipient     bytea not null check (octet_length(recipient) = 64),   -- SHA-512 bundle fingerprint
  sender        bytea not null check (octet_length(sender) = 64),      -- routing hint only, not proof
  envelope      bytea not null check (octet_length(envelope) between 1 and 262144),  -- ciphertext
  stored_at     timestamptz not null default now(),
  expires_at    timestamptz not null default now() + interval '14 days',
  delivered_at  timestamptz
);

create index envelopes_pending_idx on aether.envelopes (recipient, id) where delivered_at is null;
create index envelopes_expiry_idx on aether.envelopes (expires_at);

alter table aether.envelopes enable row level security;
revoke all on aether.envelopes from anon, authenticated;
grant select, insert, update, delete on aether.envelopes to service_role;

-- Stores one envelope. Refuses when the recipient already has too many unacknowledged messages,
-- so one sender cannot fill the store for another person.
create or replace function public.aether_relay_post(
  p_recipient_hex text,
  p_sender_hex text,
  p_envelope_hex text
)
returns bigint
language plpgsql
security invoker
set search_path = ''
as $$
declare
  rid bigint;
  pending integer;
begin
  select count(*) into pending
    from aether.envelopes e
   where e.recipient = decode(p_recipient_hex, 'hex')
     and e.delivered_at is null
     and e.expires_at > now();
  if pending >= 1000 then
    raise exception 'mailbox full' using errcode = 'P0001';
  end if;
  insert into aether.envelopes (recipient, sender, envelope)
  values (decode(p_recipient_hex, 'hex'), decode(p_sender_hex, 'hex'), decode(p_envelope_hex, 'hex'))
  returning id into rid;
  return rid;
end;
$$;

-- Returns up to p_limit pending envelopes for a recipient, oldest first. Does not acknowledge them.
create or replace function public.aether_relay_fetch(p_recipient_hex text, p_limit integer default 50)
returns table (id bigint, sender_hex text, envelope_hex text, stored_at timestamptz)
language sql
stable
security invoker
set search_path = ''
as $$
  select e.id, encode(e.sender, 'hex'), encode(e.envelope, 'hex'), e.stored_at
    from aether.envelopes e
   where e.recipient = decode(p_recipient_hex, 'hex')
     and e.delivered_at is null
     and e.expires_at > now()
   order by e.id
   limit least(greatest(coalesce(p_limit, 50), 1), 100);
$$;

-- Acknowledges envelopes for one recipient. An id that belongs to another recipient is ignored.
-- Acknowledged envelopes are deleted by aether_relay_purge.
create or replace function public.aether_relay_ack(p_recipient_hex text, p_ids bigint[])
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  n integer;
begin
  update aether.envelopes e
     set delivered_at = now()
   where e.recipient = decode(p_recipient_hex, 'hex')
     and e.id = any (p_ids)
     and e.delivered_at is null;
  get diagnostics n = row_count;
  return n;
end;
$$;

-- Deletes expired envelopes and envelopes acknowledged more than a day ago. Run from a scheduler
-- with service_role. Returns the number of rows removed.
create or replace function public.aether_relay_purge()
returns integer
language plpgsql
security invoker
set search_path = ''
as $$
declare
  n integer;
begin
  delete from aether.envelopes e
   where e.expires_at <= now()
      or (e.delivered_at is not null and e.delivered_at <= now() - interval '1 day');
  get diagnostics n = row_count;
  return n;
end;
$$;

revoke all on function
  public.aether_relay_post(text, text, text),
  public.aether_relay_fetch(text, integer),
  public.aether_relay_ack(text, bigint[]),
  public.aether_relay_purge()
from public, anon, authenticated;

grant execute on function
  public.aether_relay_post(text, text, text),
  public.aether_relay_fetch(text, integer),
  public.aether_relay_ack(text, bigint[]),
  public.aether_relay_purge()
to service_role;
