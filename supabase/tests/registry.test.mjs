// Database tests for the ÆTHER registry: RLS, grants and device revocation.
//
// Run against an EMPTY throwaway Postgres database (it creates and drops the aether schema):
//   AETHER_TEST_DATABASE_URL=postgres://postgres:...@127.0.0.1:5432/aether_test node --test supabase/tests/
// Without that variable the suite is skipped, so the foundation CI job stays green.
// The URL is read from the environment only and never printed.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

const URL_ENV = process.env.AETHER_TEST_DATABASE_URL;
const here = dirname(fileURLToPath(import.meta.url));
const migrationsDir = join(here, "..", "migrations");
const { Client } = pg;


// Deterministic 32-byte keys as lowercase hex.
const key = (n) => n.toString(16).padStart(2, "0").repeat(32);
const CA_KEY = key(0xca);
const DEV_A = key(0xaa);
const DEV_B = key(0xbb);

let admin;

async function as(role, fn) {
  const c = new Client({ connectionString: URL_ENV });
  await c.connect();
  try {
    await c.query(`set role ${role}`);
    return await fn(c);
  } finally {
    await c.query("reset role").catch(() => {});
    await c.end();
  }
}

async function expectDenied(promise) {
  await assert.rejects(promise, (err) => /permission denied/i.test(err.message) || err.code === "42501");
}

before(async () => {
  if (!URL_ENV) return;
  admin = new Client({ connectionString: URL_ENV });
  await admin.connect();
  // Supabase provides these roles; create them on a plain Postgres. Like Supabase's
  // service_role, the service role bypasses row-level security (the tables have no
  // client policies, so it is the only role that reads or writes them).
  for (const role of ["anon", "authenticated", "service_role"]) {
    const bypass = role === "service_role" ? " bypassrls" : "";
    await admin.query(
      `do $$ begin if not exists (select 1 from pg_roles where rolname = '${role}') then create role ${role} nologin${bypass}; end if; end $$`,
    );
  }
  await admin.query("drop schema if exists aether cascade");
  await admin.query("drop function if exists public.aether_register_ca(text, text)");
  await admin.query("drop function if exists public.aether_record_certificate(text, text, text, text, text, bigint, bigint, text)");
  await admin.query("drop function if exists public.aether_revoke_certificate(text, text)");
  await admin.query("drop function if exists public.aether_certificate_status(text)");
  await admin.query("drop function if exists public.aether_revoke_device(text, text)");
  await admin.query("drop function if exists public.aether_retire_ca(text)");
  await admin.query("grant usage on schema public to anon, authenticated, service_role");
  const files = readdirSync(migrationsDir).filter((f) => f.endsWith(".sql")).sort();
  for (const f of files) {
    await admin.query(readFileSync(join(migrationsDir, f), "utf8"));
  }
});

after(async () => {
  if (!admin) return;
  await admin.query("drop schema if exists aether cascade");
  await admin.end();
});

const skip = !URL_ENV ? { skip: "set AETHER_TEST_DATABASE_URL to run the registry database tests" } : {};

test("every aether table has row-level security enabled", skip, async () => {
  const { rows } = await admin.query(
    `select c.relname, c.relrowsecurity from pg_class c join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = 'aether' and c.relkind = 'r' order by c.relname`,
  );
  assert.ok(rows.length >= 4, "expected the base and certificate tables");
  for (const r of rows) assert.equal(r.relrowsecurity, true, `RLS off on ${r.relname}`);
});

test("anon and authenticated have no privilege on any aether table", skip, async () => {
  const { rows } = await admin.query(`select tablename from pg_tables where schemaname = 'aether'`);
  for (const { tablename } of rows) {
    for (const role of ["anon", "authenticated"]) {
      const { rows: p } = await admin.query(
        `select has_table_privilege($1, 'aether.' || $2, 'SELECT') as s, has_table_privilege($1, 'aether.' || $2, 'INSERT') as i`,
        [role, tablename],
      );
      assert.equal(p[0].s, false, `${role} can SELECT aether.${tablename}`);
      assert.equal(p[0].i, false, `${role} can INSERT aether.${tablename}`);
    }
  }
});

test("registry functions are callable by service_role only", skip, async () => {
  const fns = [
    "aether_register_ca(text,text)",
    "aether_record_certificate(text,text,text,text,text,bigint,bigint,text)",
    "aether_revoke_certificate(text,text)",
    "aether_certificate_status(text)",
    "aether_revoke_device(text,text)",
    "aether_retire_ca(text)",
  ];
  for (const f of fns) {
    const sig = `public.${f}`;
    const { rows } = await admin.query(
      `select has_function_privilege('anon', $1, 'EXECUTE') a,
              has_function_privilege('authenticated', $1, 'EXECUTE') u,
              has_function_privilege('service_role', $1, 'EXECUTE') s`,
      [sig],
    );
    assert.deepEqual([rows[0].a, rows[0].u, rows[0].s], [false, false, true], sig);
  }
});

test("anon cannot read the registry through a function", skip, async () => {
  await expectDenied(as("anon", (c) => c.query("select * from public.aether_certificate_status('00000000000000000000000000000000')")));
});

test("service_role registers a CA and a certificate, and the status is valid", skip, async () => {
  await as("service_role", async (c) => {
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'TEST CA') as id", [CA_KEY]);
    assert.match(ca[0].id, /^[0-9a-f]{16}$/);
    const serial = "1".repeat(32);
    await c.query(
      "select public.aether_record_certificate($1,$2,$3,'DEV-A','node',$4::bigint,$5::bigint,$6)",
      [serial, ca[0].id, DEV_A, Date.now() - 60_000, Date.now() + 3_600_000, "ab"],
    );
    const { rows } = await c.query("select status from public.aether_certificate_status($1)", [serial]);
    assert.equal(rows[0].status, "valid");
  });
});

test("revoking a device revokes its certificates and blocks new ones", skip, async () => {
  await as("service_role", async (c) => {
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'TEST CA') as id", [CA_KEY]);
    const serialB = "2".repeat(32);
    await c.query(
      "select public.aether_record_certificate($1,$2,$3,'DEV-B','node',$4::bigint,$5::bigint,$6)",
      [serialB, ca[0].id, DEV_B, Date.now() - 60_000, Date.now() + 3_600_000, "cd"],
    );
    const { rows: before } = await c.query("select status from public.aether_certificate_status($1)", [serialB]);
    assert.equal(before[0].status, "valid");

    const { rows: n } = await c.query("select public.aether_revoke_device($1, 'lost') as n", [DEV_B]);
    assert.equal(n[0].n, 1);
    const { rows: after } = await c.query("select status, revoke_reason from public.aether_certificate_status($1)", [serialB]);
    assert.equal(after[0].status, "revoked");
    assert.equal(after[0].revoke_reason, "lost");

    await assert.rejects(
      c.query(
        "select public.aether_record_certificate($1,$2,$3,'DEV-B','node',$4::bigint,$5::bigint,$6)",
        ["3".repeat(32), ca[0].id, DEV_B, Date.now(), Date.now() + 3_600_000, "ef"],
      ),
      /revoked/,
    );
  });
});

test("a key revoked before it was ever enrolled cannot be issued a certificate", skip, async () => {
  const DEV_PRE = key(0xa1);
  const serial = "9".repeat(32);
  await as("service_role", async (c) => {
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'PRE CA') as id", [CA_KEY]);
    // No device row exists for this key yet: the revoke must still record the key as revoked.
    const { rows: n } = await c.query("select public.aether_revoke_device($1, 'pre-enrol') as n", [DEV_PRE]);
    assert.equal(n[0].n, 0);
    await assert.rejects(
      c.query(
        "select public.aether_record_certificate($1,$2,$3,'PRE','node',$4::bigint,$5::bigint,'00')",
        [serial, ca[0].id, DEV_PRE, Date.now() - 60_000, Date.now() + 3_600_000],
      ),
      /revoked/,
    );
    const { rows: st } = await c.query("select status from public.aether_certificate_status($1)", [serial]);
    assert.equal(st[0].status, "unknown");
  });
});

test("a device revoked by row update is also reported revoked (no bypass)", skip, async () => {
  const serial = "4".repeat(32);
  await as("service_role", async (c) => {
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'TEST CA') as id", [CA_KEY]);
    const dev = key(0xdd);
    await c.query(
      "select public.aether_record_certificate($1,$2,$3,'DEV-D','node',$4::bigint,$5::bigint,$6)",
      [serial, ca[0].id, dev, Date.now() - 60_000, Date.now() + 3_600_000, "01"],
    );
  });
  await admin.query("update aether.devices set revoked_at = now() where public_key = decode($1, 'hex')", [key(0xdd)]);
  await as("service_role", async (c) => {
    const { rows } = await c.query("select status from public.aether_certificate_status($1)", [serial]);
    assert.equal(rows[0].status, "revoked");
  });
});

test("revoke_certificate is one-shot and unknown serials report unknown", skip, async () => {
  await as("service_role", async (c) => {
    const { rows } = await c.query("select public.aether_revoke_certificate('2'::text || repeat('2', 31), 'again') as ok");
    assert.equal(rows[0].ok, false);
    const { rows: u } = await c.query("select status from public.aether_certificate_status($1)", ["f".repeat(32)]);
    assert.equal(u[0].status, "unknown");
  });
});

test("check constraints reject malformed keys and profiles", skip, async () => {
  await as("service_role", async (c) => {
    await assert.rejects(c.query("select public.aether_register_ca('abcd', 'bad key')"), /check|octet|constraint/i);
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'TEST CA') as id", [CA_KEY]);
    await assert.rejects(
      c.query(
        "select public.aether_record_certificate($1,$2,$3,'X','superuser',$4::bigint,$5::bigint,'00')",
        ["5".repeat(32), ca[0].id, key(0xee), Date.now(), Date.now() + 1000],
      ),
      /profile|check/i,
    );
  });
});


test("a retired certificate authority issues nothing new, and retiring is one-shot", skip, async () => {
  const CA_OLD = key(0xcb);
  await as("service_role", async (c) => {
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'OLD CA') as id", [CA_OLD]);
    const { rows: first } = await c.query("select public.aether_retire_ca($1) as ok", [ca[0].id]);
    assert.equal(first[0].ok, true);
    const { rows: again } = await c.query("select public.aether_retire_ca($1) as ok", [ca[0].id]);
    assert.equal(again[0].ok, false);
    const { rows: unknown } = await c.query("select public.aether_retire_ca($1) as ok", ["0".repeat(16)]);
    assert.equal(unknown[0].ok, false);
    await assert.rejects(
      c.query(
        "select public.aether_record_certificate($1,$2,$3,'LATE','node',$4::bigint,$5::bigint,'00')",
        ["6".repeat(32), ca[0].id, key(0xef), Date.now(), Date.now() + 1000],
      ),
      /retired/,
    );
  });
});

test("a certificate issued before its CA was retired keeps its status", skip, async () => {
  const CA_KEEP = key(0xcc);
  const serial = "7".repeat(32);
  await as("service_role", async (c) => {
    const { rows: ca } = await c.query("select public.aether_register_ca($1, 'KEEP CA') as id", [CA_KEEP]);
    await c.query(
      "select public.aether_record_certificate($1,$2,$3,'KEEP','node',$4::bigint,$5::bigint,'ab')",
      [serial, ca[0].id, key(0xf1), Date.now() - 60_000, Date.now() + 3_600_000],
    );
    await c.query("select public.aether_retire_ca($1)", [ca[0].id]);
    const { rows } = await c.query("select status from public.aether_certificate_status($1)", [serial]);
    assert.equal(rows[0].status, "valid");
  });
});

// Concurrency: the row locks in 20261203130000_aether_issue_row_locks.sql must order a revoke
// against an issuance for the same device, in either direction. Each side runs in its own
// transaction on its own connection.
async function session(role) {
  const c = new Client({ connectionString: URL_ENV });
  await c.connect();
  await c.query(`set role ${role}`);
  return c;
}
const pause = (ms) => new Promise((r) => setTimeout(r, ms));

test("a revoke in flight blocks issuance for that device, which is then refused", skip, async () => {
  const CA_RACE = key(0xc1);
  const DEV_RACE = key(0xe1);
  const setup = await session("service_role");
  try {
    const { rows: ca } = await setup.query("select public.aether_register_ca($1, 'RACE CA') as id", [CA_RACE]);
    // Issue one certificate first so the device row exists and the revoke has a row to lock.
    await setup.query(
      "select public.aether_record_certificate($1,$2,$3,'RACE','node',$4::bigint,$5::bigint,'00')",
      ["a".repeat(32), ca[0].id, DEV_RACE, Date.now() - 60_000, Date.now() + 3_600_000],
    );
    const revoker = await session("service_role");
    const issuer = await session("service_role");
    try {
      await revoker.query("begin");
      await revoker.query("select public.aether_revoke_device($1, 'race') as n", [DEV_RACE]);
      const issue = issuer.query(
        "select public.aether_record_certificate($1,$2,$3,'RACE','node',$4::bigint,$5::bigint,'00')",
        ["8".repeat(32), ca[0].id, DEV_RACE, Date.now() - 60_000, Date.now() + 3_600_000],
      );
      let finished = false;
      issue.then(() => { finished = true; }, () => { finished = true; });
      await pause(300);
      assert.equal(finished, false, "issuance must wait for the revoke to commit");
      await revoker.query("commit");
      await assert.rejects(issue, /revoked/);
    } finally {
      await revoker.end();
      await issuer.end();
    }
  } finally {
    await setup.end();
  }
});

test("an issuance in flight is revoked by a revoke that waits for it", skip, async () => {
  const CA_RACE2 = key(0xc2);
  const DEV_RACE2 = key(0xe2);
  const setup = await session("service_role");
  try {
    const { rows: ca } = await setup.query("select public.aether_register_ca($1, 'RACE CA 2') as id", [CA_RACE2]);
    await setup.query(
      "select public.aether_record_certificate($1,$2,$3,'RACE2','node',$4::bigint,$5::bigint,'00')",
      ["b".repeat(32), ca[0].id, DEV_RACE2, Date.now() - 60_000, Date.now() + 3_600_000],
    );
    const issuer = await session("service_role");
    const revoker = await session("service_role");
    try {
      await issuer.query("begin");
      await issuer.query(
        "select public.aether_record_certificate($1,$2,$3,'RACE2','node',$4::bigint,$5::bigint,'00')",
        ["c".repeat(32), ca[0].id, DEV_RACE2, Date.now() - 60_000, Date.now() + 3_600_000],
      );
      const revoke = revoker.query("select public.aether_revoke_device($1, 'race2') as n", [DEV_RACE2]);
      let finished = false;
      revoke.then(() => { finished = true; }, () => { finished = true; });
      await pause(300);
      assert.equal(finished, false, "the revoke must wait for the issuance to commit");
      await issuer.query("commit");
      const { rows } = await revoke;
      assert.equal(rows[0].n, 2, "the revoke must also take the certificate issued during the race");
      const { rows: st } = await setup.query("select status from public.aether_certificate_status($1)", ["c".repeat(32)]);
      assert.equal(st[0].status, "revoked");
    } finally {
      await issuer.end();
      await revoker.end();
    }
  } finally {
    await setup.end();
  }
});

// ---- Key directory (public key bundles for end-to-end encrypted messages) ----
const hexn = (n, bytes) => n.toString(16).padStart(2, "0").repeat(bytes);
const BUNDLE_X448 = hexn(0x52, 56);
const BUNDLE_KEM = hexn(0x53, 1568);
const BUNDLE_SIGN = hexn(0x54, 32);
// The directory fingerprint is SHA-512("AETHER-BUNDLE-v2" || X448 || ML-KEM || Ed25519), as core/src/bundle.rs derives it.
const bundleFp = (x448, kem, sign) =>
  createHash("sha512").update(Buffer.from("AETHER-BUNDLE-v2", "utf8")).update(Buffer.from(x448 + kem + sign, "hex")).digest("hex");
const BUNDLE_FP = bundleFp(BUNDLE_X448, BUNDLE_KEM, BUNDLE_SIGN);
// Cross-language vector: must equal the value asserted in core/src/bundle.rs (matches_the_cross_language_test_vector).
const BUNDLE_VECTOR = "9c6cf6d2edf70728d3ba642539b451aa5528aa323f9efa757aa6a5fd45c9e725b9a7395fba0b7412d4c4b8d0fb7eaabe23d4f2143694c49f8d86f545ae4a7c63";

test("key directory: service role publishes, re-publishes idempotently and fetches", skip, async () => {
  await as("service_role", async (c) => {
    await c.query("select public.aether_publish_key_bundle('cumulus-subject-1', $1, $2, $3, $4)", [BUNDLE_FP, BUNDLE_X448, BUNDLE_KEM, BUNDLE_SIGN]);
    // Same bundle again is a no-op, not an error.
    await c.query("select public.aether_publish_key_bundle('cumulus-subject-1', $1, $2, $3, $4)", [BUNDLE_FP, BUNDLE_X448, BUNDLE_KEM, BUNDLE_SIGN]);
    const { rows } = await c.query("select * from public.aether_fetch_key_bundles('cumulus-subject-1')");
    assert.equal(rows.length, 1);
    assert.equal(rows[0].fingerprint_hex, BUNDLE_FP);
    assert.equal(rows[0].x448_hex, BUNDLE_X448);
    assert.equal(rows[0].kem_hex, BUNDLE_KEM);
    assert.equal(rows[0].sign_hex, BUNDLE_SIGN);
  });
});

test("key directory: a fingerprint cannot be re-pointed at other keys", skip, async () => {
  await as("service_role", async (c) => {
    await assert.rejects(
      c.query("select public.aether_publish_key_bundle('cumulus-subject-1', $1, $2, $3, $4)", [BUNDLE_FP, hexn(0x99, 56), BUNDLE_KEM, BUNDLE_SIGN]),
      /does not match the keys/,
    );
    await assert.rejects(
      c.query("select public.aether_publish_key_bundle('someone-else', $1, $2, $3, $4)", [BUNDLE_FP, BUNDLE_X448, BUNDLE_KEM, BUNDLE_SIGN]),
      /different keys/,
    );
  });
});

test("key directory: a fingerprint not derived from the keys is refused (no squatting)", skip, async () => {
  await as("service_role", async (c) => {
    // A caller picks a fingerprint it does not own and tries to register its own keys under it.
    await assert.rejects(
      c.query("select public.aether_publish_key_bundle('squatter', $1, $2, $3, $4)", [hexn(0x98, 64), hexn(0x97, 56), BUNDLE_KEM, BUNDLE_SIGN]),
      /does not match the keys/,
    );
    const { rows } = await c.query("select count(*)::int as n from aether.key_bundles where subject = 'squatter'");
    assert.equal(rows[0].n, 0);
  });
});

test("key directory: a revoked bundle is no longer fetched", skip, async () => {
  await as("service_role", async (c) => {
    const { rows: n } = await c.query("select public.aether_revoke_key_bundle($1, 'lost device') as n", [BUNDLE_FP]);
    assert.equal(n[0].n, 1);
    const { rows } = await c.query("select * from public.aether_fetch_key_bundles('cumulus-subject-1')");
    assert.equal(rows.length, 0);
    const { rows: again } = await c.query("select public.aether_revoke_key_bundle($1, 'again') as n", [BUNDLE_FP]);
    assert.equal(again[0].n, 0);
  });
});

test("key directory: client roles cannot read the table or call its functions", skip, async () => {
  for (const role of ["anon", "authenticated"]) {
    await expectDenied(as(role, (c) => c.query("select * from aether.key_bundles")));
    await expectDenied(as(role, (c) => c.query("select * from public.aether_fetch_key_bundles('cumulus-subject-1')")));
    await expectDenied(as(role, (c) => c.query("select public.aether_publish_key_bundle('x', $1, $2, $3, $4)", [BUNDLE_FP, BUNDLE_X448, BUNDLE_KEM, BUNDLE_SIGN])));
  }
});

test("key directory: check constraints reject wrong key sizes", skip, async () => {
  await as("service_role", async (c) => {
    await assert.rejects(
      c.query("select public.aether_publish_key_bundle('s', $1, $2, $3, $4)", [bundleFp(hexn(0x62, 55), BUNDLE_KEM, BUNDLE_SIGN), hexn(0x62, 55), BUNDLE_KEM, BUNDLE_SIGN]),
      /wrong length|check constraint/,
    );
    await assert.rejects(
      c.query("select public.aether_publish_key_bundle('s', $1, $2, $3, $4)", [bundleFp(hexn(0x63, 56), BUNDLE_KEM, hexn(0x64, 31)), hexn(0x63, 56), BUNDLE_KEM, hexn(0x64, 31)]),
      /wrong length|check constraint/,
    );
  });
});

// ---- Message relay (ciphertext only; the server never holds a key or a plaintext) ----
const RELAY_TO = hexn(0x71, 64);
const RELAY_FROM = hexn(0x72, 64);
const RELAY_CIPHERTEXT = hexn(0x73, 300);

test("relay: an envelope is stored as the exact ciphertext bytes and fetched until acknowledged", skip, async () => {
  await as("service_role", async (c) => {
    const { rows: [posted] } = await c.query("select public.aether_relay_post($1, $2, $3) as id", [RELAY_TO, RELAY_FROM, RELAY_CIPHERTEXT]);
    const { rows: fetched } = await c.query("select * from public.aether_relay_fetch($1)", [RELAY_TO]);
    assert.equal(fetched.length, 1);
    assert.equal(fetched[0].id, posted.id);
    assert.equal(fetched[0].sender_hex, RELAY_FROM);
    assert.equal(fetched[0].envelope_hex, RELAY_CIPHERTEXT);
    // Fetching does not acknowledge: the same envelope is still there.
    const { rows: again } = await c.query("select * from public.aether_relay_fetch($1)", [RELAY_TO]);
    assert.equal(again.length, 1);
    const { rows: [acked] } = await c.query("select public.aether_relay_ack($1, array[$2]::bigint[]) as n", [RELAY_TO, posted.id]);
    assert.equal(acked.n, 1);
    const { rows: gone } = await c.query("select * from public.aether_relay_fetch($1)", [RELAY_TO]);
    assert.equal(gone.length, 0);
  });
});

test("relay: acknowledging with another recipient's id does nothing", skip, async () => {
  await as("service_role", async (c) => {
    const { rows: [posted] } = await c.query("select public.aether_relay_post($1, $2, $3) as id", [RELAY_TO, RELAY_FROM, RELAY_CIPHERTEXT]);
    const { rows: [wrong] } = await c.query("select public.aether_relay_ack($1, array[$2]::bigint[]) as n", [hexn(0x7f, 64), posted.id]);
    assert.equal(wrong.n, 0);
    const { rows: still } = await c.query("select * from public.aether_relay_fetch($1)", [RELAY_TO]);
    assert.equal(still.length, 1);
    await c.query("select public.aether_relay_ack($1, array[$2]::bigint[])", [RELAY_TO, posted.id]);
  });
});

test("relay: fetch returns oldest first and respects the limit bounds", skip, async () => {
  await as("service_role", async (c) => {
    const ids = [];
    for (let i = 0; i < 3; i++) {
      const { rows: [r] } = await c.query("select public.aether_relay_post($1, $2, $3) as id", [hexn(0x74, 64), RELAY_FROM, hexn(0x80 + i, 32)]);
      ids.push(r.id);
    }
    const { rows: two } = await c.query("select * from public.aether_relay_fetch($1, 2)", [hexn(0x74, 64)]);
    assert.deepEqual(two.map((r) => r.id), ids.slice(0, 2));
    // A zero or huge limit is clamped to 1..100, never an error or an unbounded read.
    const { rows: zero } = await c.query("select * from public.aether_relay_fetch($1, 0)", [hexn(0x74, 64)]);
    assert.equal(zero.length, 1);
    const { rows: huge } = await c.query("select * from public.aether_relay_fetch($1, 100000)", [hexn(0x74, 64)]);
    assert.equal(huge.length, 3);
    await c.query("select public.aether_relay_ack($1, $2::bigint[])", [hexn(0x74, 64), ids]);
  });
});

test("relay: empty and oversized envelopes are refused by the database", skip, async () => {
  await as("service_role", async (c) => {
    await assert.rejects(c.query("select public.aether_relay_post($1, $2, '')", [RELAY_TO, RELAY_FROM]), /check constraint/);
    const tooBig = hexn(0x90, 262145);
    await assert.rejects(c.query("select public.aether_relay_post($1, $2, $3)", [RELAY_TO, RELAY_FROM, tooBig]), /check constraint/);
    const { rows: none } = await c.query("select * from public.aether_relay_fetch($1)", [RELAY_TO]);
    assert.equal(none.length, 0);
  });
});

test("relay: the table holds no plaintext-bearing column, only routing and ciphertext", skip, async () => {
  await as("service_role", async (c) => {
    const { rows } = await c.query(
      "select column_name from information_schema.columns where table_schema = 'aether' and table_name = 'envelopes' order by ordinal_position",
    );
    assert.deepEqual(
      rows.map((r) => r.column_name),
      ["id", "recipient", "sender", "envelope", "stored_at", "expires_at", "delivered_at"],
    );
  });
});

test("relay: a recipient's mailbox refuses new mail past 1000 pending envelopes", { ...skip, timeout: 120000 }, async () => {
  await as("service_role", async (c) => {
    const full = hexn(0x75, 64);
    // Five senders with 200 each: the per-sender quota (200) is not what this test exercises.
    for (let i = 0; i < 1000; i++) {
      await c.query("select public.aether_relay_post($1, $2, $3)", [full, hexn(0x40 + Math.floor(i / 200), 64), hexn(0xa0, 16)]);
    }
    await assert.rejects(c.query("select public.aether_relay_post($1, $2, $3)", [full, RELAY_FROM, hexn(0xa0, 16)]), /mailbox full/);
    // Another recipient is unaffected.
    await c.query("select public.aether_relay_post($1, $2, $3)", [RELAY_TO, RELAY_FROM, hexn(0xa0, 16)]);
    await c.query("delete from aether.envelopes where recipient = decode($1, 'hex')", [full]);
  });
});

test("relay: one sender holds at most 200 pending envelopes in a mailbox; other senders are not blocked", { ...skip, timeout: 120000 }, async () => {
  await as("service_role", async (c) => {
    const box = hexn(0x77, 64);
    const greedy = hexn(0x78, 64);
    const other = hexn(0x79, 64);
    for (let i = 0; i < 200; i++) {
      await c.query("select public.aether_relay_post($1, $2, $3)", [box, greedy, hexn(0xd0, 16)]);
    }
    await assert.rejects(c.query("select public.aether_relay_post($1, $2, $3)", [box, greedy, hexn(0xd0, 16)]), /sender quota/);
    // A different sender can still reach the same mailbox.
    await c.query("select public.aether_relay_post($1, $2, $3)", [box, other, hexn(0xd1, 16)]);
    // Once the greedy sender's envelopes are acknowledged, its quota frees up.
    const { rows: mine } = await c.query("select id from aether.envelopes where recipient = decode($1, 'hex') and sender = decode($2, 'hex')", [box, greedy]);
    await c.query("select public.aether_relay_ack($1, $2::bigint[])", [box, mine.map((r) => r.id)]);
    await c.query("select public.aether_relay_post($1, $2, $3)", [box, greedy, hexn(0xd0, 16)]);
    await c.query("delete from aether.envelopes where recipient = decode($1, 'hex')", [box]);
  });
});

test("relay: purge removes expired and long-acknowledged envelopes only", skip, async () => {
  await as("service_role", async (c) => {
    const { rows: [live] } = await c.query("select public.aether_relay_post($1, $2, $3) as id", [hexn(0x76, 64), RELAY_FROM, hexn(0xb0, 16)]);
    const { rows: [expired] } = await c.query("select public.aether_relay_post($1, $2, $3) as id", [hexn(0x76, 64), RELAY_FROM, hexn(0xb1, 16)]);
    const { rows: [old] } = await c.query("select public.aether_relay_post($1, $2, $3) as id", [hexn(0x76, 64), RELAY_FROM, hexn(0xb2, 16)]);
    await c.query("update aether.envelopes set expires_at = now() - interval '1 minute' where id = $1", [expired.id]);
    await c.query("update aether.envelopes set delivered_at = now() - interval '2 days', expires_at = now() + interval '1 day' where id = $1", [old.id]);
    const { rows: [purged] } = await c.query("select public.aether_relay_purge() as n");
    assert.equal(purged.n, 2);
    const { rows: left } = await c.query("select id from aether.envelopes where recipient = decode($1, 'hex')", [hexn(0x76, 64)]);
    assert.deepEqual(left.map((r) => r.id), [live.id]);
    await c.query("select public.aether_relay_ack($1, array[$2]::bigint[])", [hexn(0x76, 64), live.id]);
  });
});

test("relay: client roles cannot post, fetch, acknowledge, purge or read the table", skip, async () => {
  for (const role of ["anon", "authenticated"]) {
    await expectDenied(as(role, (c) => c.query("select * from aether.envelopes")));
    await expectDenied(as(role, (c) => c.query("select * from public.aether_relay_fetch($1)", [RELAY_TO])));
    await expectDenied(as(role, (c) => c.query("select public.aether_relay_post($1, $2, $3)", [RELAY_TO, RELAY_FROM, RELAY_CIPHERTEXT])));
    await expectDenied(as(role, (c) => c.query("select public.aether_relay_ack($1, array[1]::bigint[])", [RELAY_TO])));
    await expectDenied(as(role, (c) => c.query("select public.aether_relay_purge()")));
  }
});

test("key directory: rotation publishes a new bundle, the old one is revoked and only the new one is fetched", skip, async () => {
  const subject = "cumulus-rotation-subject";
  const oldFp = bundleFp(hexn(0xc3, 56), BUNDLE_KEM, BUNDLE_SIGN);
  const newFp = bundleFp(hexn(0xc4, 56), BUNDLE_KEM, BUNDLE_SIGN);
  await as("service_role", async (c) => {
    await c.query("select public.aether_publish_key_bundle($1, $2, $3, $4, $5)", [subject, oldFp, hexn(0xc3, 56), BUNDLE_KEM, BUNDLE_SIGN]);
    // A second device or a rotated key is published under the same subject before the old one is revoked.
    await c.query("select public.aether_publish_key_bundle($1, $2, $3, $4, $5)", [subject, newFp, hexn(0xc4, 56), BUNDLE_KEM, BUNDLE_SIGN]);
    const { rows: both } = await c.query("select fingerprint_hex from public.aether_fetch_key_bundles($1)", [subject]);
    assert.deepEqual(both.map((r) => r.fingerprint_hex).sort(), [oldFp, newFp].sort());
    await c.query("select public.aether_revoke_key_bundle($1, 'rotated')", [oldFp]);
    const { rows: only } = await c.query("select fingerprint_hex from public.aether_fetch_key_bundles($1)", [subject]);
    assert.deepEqual(only.map((r) => r.fingerprint_hex), [newFp]);
    // The revoked fingerprint cannot be published again with the same or new keys.
    await assert.rejects(
      c.query("select public.aether_publish_key_bundle($1, $2, $3, $4, $5)", [subject, oldFp, hexn(0xc3, 56), BUNDLE_KEM, BUNDLE_SIGN]),
      /re-published|different keys|revoked/,
    );
  });
});
