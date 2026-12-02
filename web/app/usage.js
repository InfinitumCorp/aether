// HRVST usage collection for ÆTHER MIL Web, app id "aether".
//
// The collector is the official HRVST file, copied unchanged into hrvst-usage.js (HRVST
// src/collector/hrvst-usage.js, commit ee5b86d). It is loaded from this origin, never from HRVST's.
// Collection is built in and always on: there is no opt-in and no product-level off switch.
//
// It stays idle until both of these exist:
//   1. The HRVST usage endpoint, set in index.html as <meta name="hrvst-usage-endpoint" content="…">:
//      https, ending in /v1/usage. It is empty on purpose: there is no production HRVST host yet.
//      When one is set, add its origin to connect-src in _headers and vercel.json too.
//   2. A Cumulus ID token from window.CumulusID.token(). The collector also listens for the
//      "cumulus-id" event, so collection starts as soon as a sign-in provides one.
//
// What ÆTHER sends is an action name and a few booleans or short words. Never message text,
// call signs, keys, fingerprints, node addresses, burner numbers, precedence or coordinates.

const IDLE = Object.freeze({
  track() {},
  enable: () => Promise.resolve(false),
  clear() {},
  isEnabled: () => false,
});

/** The configured endpoint as `https://host[/path]/v1/usage`, or null when unset or not acceptable. */
export function usageEndpoint(raw) {
  const value = String(raw ?? '').trim();
  if (!value) return null;
  let u;
  try { u = new URL(value); } catch { return null; }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) return null;
  const path = u.pathname.replace(/\/+$/, '');
  if (!path.endsWith('/v1/usage')) return null;
  return u.origin + path;
}

/** The signed-in person's Cumulus ID token, or null. */
export function cumulusToken() {
  try {
    const t = globalThis.CumulusID?.token?.();
    return typeof t === 'string' && t ? t : null;
  } catch {
    return null;
  }
}

/** The collector for ÆTHER, or a no-op one while the endpoint is unset or the collector is missing. */
export function createUsage({ endpoint, collector = globalThis.HRVSTUsage, token = cumulusToken } = {}) {
  const url = usageEndpoint(endpoint);
  if (!url || typeof collector?.init !== 'function') return IDLE;
  return collector.init({ app: 'aether', endpoint: url, token });
}

const meta = typeof document === 'undefined' ? null : document.querySelector('meta[name="hrvst-usage-endpoint"]');
export const usage = createUsage({ endpoint: meta?.content });
