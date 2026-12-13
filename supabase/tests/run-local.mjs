// Runs the registry database tests against a real, throwaway PostgreSQL on this machine.
//
//   cd supabase/tests && npm install && npm run test:local
//
// It starts PostgreSQL with the `embedded-postgres` package (binaries bundled in the
// package, data in a temporary directory), points AETHER_TEST_DATABASE_URL at it, runs
// `node --test`, then stops the server and deletes the data. The password is generated
// per run and never printed. CI runs the same tests against a Postgres service container
// (.github/workflows/test-supabase.yml).

import EmbeddedPostgres from "embedded-postgres";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const port = Number(process.env.AETHER_TEST_PORT || 50000 + Math.floor(Math.random() * 10000));
const password = randomBytes(16).toString("hex");
const dataDir = mkdtempSync(join(tmpdir(), "aether-pg-"));

const pg = new EmbeddedPostgres({
  databaseDir: join(dataDir, "data"),
  user: "postgres",
  password,
  port,
  persistent: false,
  initdbFlags: ["--encoding=UTF8", "--locale=C"],
});

let code = 1;
let failure = "the test database did not start";
try {
  await pg.initialise();
  await pg.start();
  await pg.createDatabase("aether_test");
  const url = `postgres://postgres:${encodeURIComponent(password)}@127.0.0.1:${port}/aether_test`;
  code = await new Promise((resolve, reject) => {
    // Node 22 does not accept a directory here. CI already names the file in `npm test`.
    const child = spawn(process.execPath, ["--test", "registry.test.mjs"], {
      cwd: fileURLToPath(new URL(".", import.meta.url)),
      env: { ...process.env, AETHER_TEST_DATABASE_URL: url },
      stdio: "inherit",
    });
    child.on("error", reject);
    child.on("exit", (c) => resolve(c ?? 1));
  });
  failure = "";
} catch (err) {
  failure = `run-local: ${err?.message ?? err}`;
} finally {
  // pg.stop() can hang on Windows after the server has exited; bound it.
  await Promise.race([
    pg.stop().catch(() => {}),
    new Promise((r) => setTimeout(r, 20000)),
  ]);
  // On Windows the server can keep files open for a moment after stop(). Retry, then warn
  // without failing the run: the data directory is in the OS temp folder and is harmless.
  let removed = false;
  for (let attempt = 0; attempt < 5 && !removed; attempt++) {
    try {
      rmSync(dataDir, { recursive: true, force: true });
      removed = true;
    } catch {
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
  if (!removed) console.warn(`run-local: could not delete ${dataDir}; remove it by hand`);
}
if (failure) console.error(failure);
process.exit(failure ? 1 : code);
