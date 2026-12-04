-- ÆTHER message relay: per-sender quota and serialized posts.
--
-- The earlier relay capped a mailbox at 1000 pending envelopes, but the count and the insert were
-- not serialized, so concurrent posts could overshoot the cap, and one sender could take every
-- slot in a mailbox. This migration:
--
-- 1. takes a transaction-scoped advisory lock per recipient before counting, so the mailbox cap
--    holds under concurrency;
-- 2. caps the pending envelopes one sender may hold in one mailbox at 200, so a single sender
--    cannot fill a mailbox that other senders need.
--
-- The sender field is a routing hint, not proof (see the table comment). The per-sender quota is
-- therefore a brake on honest or careless flooding, not a defence against a forged sender. Sender
-- authentication belongs to the backend function in front of these RPCs (Cumulus ID), which is
-- the only caller (service_role).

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
  from_sender integer;
begin
  -- Serialize posts to one mailbox. Released automatically at the end of the transaction.
  perform pg_advisory_xact_lock(hashtextextended('aether.relay:' || p_recipient_hex, 0));

  select count(*) into pending
    from aether.envelopes e
   where e.recipient = decode(p_recipient_hex, 'hex')
     and e.delivered_at is null
     and e.expires_at > now();
  if pending >= 1000 then
    raise exception 'mailbox full' using errcode = 'P0001';
  end if;

  select count(*) into from_sender
    from aether.envelopes e
   where e.recipient = decode(p_recipient_hex, 'hex')
     and e.sender = decode(p_sender_hex, 'hex')
     and e.delivered_at is null
     and e.expires_at > now();
  if from_sender >= 200 then
    raise exception 'sender quota exceeded for this mailbox' using errcode = 'P0001';
  end if;

  insert into aether.envelopes (recipient, sender, envelope)
  values (decode(p_recipient_hex, 'hex'), decode(p_sender_hex, 'hex'), decode(p_envelope_hex, 'hex'))
  returning id into rid;
  return rid;
end;
$$;

revoke all on function public.aether_relay_post(text, text, text) from public, anon, authenticated;
grant execute on function public.aether_relay_post(text, text, text) to service_role;
