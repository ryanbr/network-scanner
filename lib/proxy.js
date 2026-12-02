/**
 * Proxy Module for NWSS Network Scanner
 * ======================================
 * Routes specific site URLs through SOCKS5, SOCKS4, HTTP, or HTTPS proxies.
 *
 * Chromium's --proxy-server flag is browser-wide, so sites requiring a proxy
 * need a separate browser instance. This module handles:
 *   - Parsing proxy URLs (all supported protocols)
 *   - Generating Chromium launch args
 *   - Per-page authentication via Puppeteer
 *   - Proxy bypass lists
 *   - Proxy health checks
 *
 * CONFIG EXAMPLES:
 *
 *   SOCKS5 (no auth):
 *     "proxy": "socks5://127.0.0.1:1080"
 *
 *   SOCKS5 with auth:
 *     "proxy": "socks5://user:pass@127.0.0.1:1080"
 *     Chromium itself cannot authenticate SOCKS5 (crbug.com/256785), so
 *     this module auto-starts an in-process no-auth SOCKS5 relay
 *     (lib/socks-relay.js) that does the upstream RFC 1929 auth. Chromium
 *     connects to the local relay (no auth — which it CAN do) and the
 *     relay tunnels to the authenticated upstream. Transparent: keep the
 *     socks5://user:pass@host form in config. Requires prepareSocksRelays()
 *     to be awaited once before the scan loop (nwss.js does this).
 *     NOTE: socks4 with auth is still unsupported (userId-only,
 *     near-extinct) — use socks5 or an authenticated HTTP proxy.
 *
 *   HTTP proxy (corporate):
 *     "proxy": "http://proxy.corp.com:3128"
 *
 *   HTTP proxy with auth:
 *     "proxy": "http://user:pass@proxy.corp.com:8080"
 *
 *   HTTPS proxy:
 *     "proxy": "https://secure-proxy.example.com:8443"
 *
 *   Capping concurrent tunnels (providers cap per account; past the cap they
 *   shed rather than refuse cleanly, and a shed main document loses the page):
 *     "proxy": "socks5://user:pass@host:1080",
 *     "proxy_max_tunnels": 80
 *
 *   With bypass list and remote DNS:
 *     "proxy": "socks5://127.0.0.1:1080",
 *     "proxy_bypass": ["localhost", "127.0.0.1", "*.local"],
 *     "proxy_remote_dns": true
 *
 *   Debug mode:
 *     "proxy": "socks5://127.0.0.1:1080",
 *     "proxy_debug": true
 *
 *   Legacy key (backwards compatible):
 *     "socks5_proxy": "socks5://127.0.0.1:1080"
 *
 * INTEGRATION (in nwss.js):
 *   const { needsProxy, getProxyArgs, applyProxyAuth, getProxyInfo } = require('./lib/proxy');
 *
 *   // Before browser launch
 *   if (needsProxy(siteConfig)) {
 *     const proxyArgs = getProxyArgs(siteConfig, forceDebug);
 *     browserArgs.push(...proxyArgs);
 *   }
 *
 *   // After page creation, before page.goto()
 *   await applyProxyAuth(page, siteConfig, forceDebug);
 *
 * @version 1.2.0
 */

const net = require('net');
const { formatLogMessage } = require('./colorize');
const { ensureRelay, getRelayPort, getRelayStats: getSocksRelayStats, closeAllRelays: closeAllSocksRelays, upstreamKey } = require('./socks-relay');

// Note: no separate subsystem TAG here — formatLogMessage('proxy', ...)
// already emits the `[proxy]` prefix from the severity. socks-relay.js's
// pattern (`[proxy] [socks-relay] ...`) is correct THERE because its
// module name differs from the severity. For this file the module IS the
// severity, so a second '[proxy]' would be redundant double-prefix.

const SUPPORTED_PROTOCOLS = ['socks5', 'socks4', 'http', 'https'];

const DEFAULT_PORTS = {
  socks5: 1080,
  socks4: 1080,
  http: 8080,
  https: 8443
};

/**
 * Returns the configured proxy URL string from siteConfig.
 * Supports both "proxy" (preferred) and "socks5_proxy" (legacy) keys.
 *
 * @param {object} siteConfig
 * @returns {string|null}
 */
function getConfiguredProxy(siteConfig) {
  return siteConfig.proxy || siteConfig.socks5_proxy || null;
}

/**
 * Parses a proxy URL into components.
 * Accepts: protocol://host:port, protocol://user:pass@host:port, bare host:port
 *
 * @param {string} proxyUrl - Proxy URL string
 * @returns {object|null} Parsed proxy or null if invalid
 */
function parseProxyUrl(proxyUrl) {
  if (!proxyUrl || typeof proxyUrl !== 'string') return null;

  let cleaned = proxyUrl.trim();

  // Normalise bare host:port to socks5:// URL
  if (!cleaned.includes('://')) {
    cleaned = `socks5://${cleaned}`;
  }

  try {
    const url = new URL(cleaned);
    const protocol = url.protocol.replace(':', '');

    if (!SUPPORTED_PROTOCOLS.includes(protocol)) return null;

    const host = url.hostname;
    if (!host) return null;

    const port = parseInt(url.port, 10) || DEFAULT_PORTS[protocol] || 1080;
    // Reject obvious typos at parse time rather than passing a >65535 port
    // through to Chromium and getting an opaque downstream error. Port 0
    // is technically OS-assigned but never a valid proxy target.
    if (port < 1 || port > 65535) return null;
    // decodeURIComponent throws URIError on a literal '%' that isn't a valid
    // escape (e.g. a password containing '%'). Fall back to the raw value so
    // an otherwise-valid proxy isn't rejected as "Invalid proxy URL".
    const safeDecode = (v) => { try { return decodeURIComponent(v); } catch (_) { return v; } };
    const username = url.username ? safeDecode(url.username) : null;
    const password = url.password ? safeDecode(url.password) : null;

    return { protocol, host, port, username, password };
  } catch (_) {
    return null;
  }
}

/**
 * Checks if a site config requires a proxy
 *
 * @param {object} siteConfig
 * @returns {boolean}
 */
function needsProxy(siteConfig) {
  return !!getConfiguredProxy(siteConfig);
}

/**
 * Pre-start local no-auth SOCKS5 relays for every distinct authenticated
 * SOCKS5 upstream across the given site configs. Must be awaited ONCE
 * before the scan loop — getProxyArgs() then does a pure sync lookup of
 * the relay port, so the fragile per-batch browser-launch path stays
 * synchronous.
 *
 * @param {object[]} siteConfigs
 * @param {boolean} forceDebug
 * @returns {Promise<number>} count of relays started
 */
async function prepareSocksRelays(siteConfigs, forceDebug = false) {
  let started = 0;
  const seen = new Set();
  for (const cfg of (siteConfigs || [])) {
    const url = getConfiguredProxy(cfg);
    if (!url) continue;
    const parsed = parseProxyUrl(url);
    // Only socks5 with credentials needs a relay. socks4-auth stays
    // unsupported (near-extinct, userId-only); http/https auth works
    // natively via page.authenticate().
    if (!parsed || parsed.protocol !== 'socks5' || !parsed.username) continue;
    // Opt-in concurrent-tunnel cap. Validated here rather than in the relay so
    // a bad value is reported once at setup instead of silently disabling the
    // gate the operator asked for. A numeric STRING ("80") is accepted on
    // purpose -- Number() takes it and the repo is tolerant of that shape
    // elsewhere (proxy_bypass takes a string or an array); what is rejected is
    // a value that cannot mean a cap: 0, negative, fractional, or non-numeric.
    let maxTunnels = 0;
    if (cfg.proxy_max_tunnels !== undefined) {
      const n = Number(cfg.proxy_max_tunnels);
      if (Number.isInteger(n) && n > 0) {
        maxTunnels = n;
      } else {
        console.warn(formatLogMessage('proxy', `Ignoring proxy_max_tunnels: ${JSON.stringify(cfg.proxy_max_tunnels)} is not a positive integer`));
      }
    }
    // Use the relay module's own identity function rather than a second copy of
    // the rule here. They used to be separate strings that happened to agree;
    // when the relay's identity gained the password hash, a stale copy here
    // would have skipped starting a relay that getRelayPort then could not find,
    // turning a silent wrong-credential reuse into a silent connection failure.
    const key = upstreamKey(parsed);
    if (seen.has(key)) {
      // Same credentials as an earlier site, so the relay already exists -- but
      // this site may ask for a STRICTER tunnel cap than the site that created
      // it, and `continue` would drop that on the floor. ensureRelay is
      // idempotent and keeps the lower cap, so let it see this value too.
      if (maxTunnels > 0) await ensureRelay(parsed, forceDebug, maxTunnels);
      continue;
    }
    seen.add(key);
    try {
      await ensureRelay(parsed, forceDebug, maxTunnels);
      started++;
    } catch (e) {
      console.warn(formatLogMessage('proxy', `Failed to start SOCKS5 auth relay for ${parsed.host}:${parsed.port}: ${e.message}`));
    }
  }
  return started;
}

/**
 * Returns Chromium launch arguments for the configured proxy.
 *
 * @param {object} siteConfig
 * @param {boolean} forceDebug
 * @returns {string[]} Array of Chromium args (empty if no proxy configured)
 */
function getProxyArgs(siteConfig, forceDebug = false) {
  const proxyUrl = getConfiguredProxy(siteConfig);
  if (!proxyUrl) return [];

  const parsed = parseProxyUrl(proxyUrl);
  if (!parsed) {
    // Strip user:pass before echoing the URL — same redaction policy as
    // getProxyInfo() / applyProxyAuth / socks-relay logs. Without this, a
    // proxy URL with embedded creds (`socks5://user:pass@host:port`) that
    // fails parse (typo in protocol, port out of range, etc.) leaks the
    // raw creds to stderr. Regex handles both scheme-prefixed
    // (`socks5://user:pass@`) and bare (`user:pass@`) forms — the latter
    // because parseProxyUrl normalises bare host:port internally so the
    // user-supplied string still reaches here unchanged.
    const safeUrl = String(proxyUrl).replace(
      /^([a-z0-9+]+:\/\/)?[^@\s]+@/i,
      (_m, scheme) => `${scheme || ''}[redacted]@`
    );
    console.warn(formatLogMessage('proxy', `Invalid proxy URL: ${safeUrl}`));
    return [];
  }

  // Authenticated SOCKS5: Chromium can't auth SOCKS, so point it at the
  // local no-auth relay (started upfront by prepareSocksRelays) which does
  // the upstream auth. Credentials never reach Chromium. The relay speaks
  // SOCKS5 and forwards domain addresses, so the remote-DNS rule below
  // still applies correctly to the localhost hop.
  let effectiveHost = parsed.host;
  let effectivePort = parsed.port;
  let effectiveProto = parsed.protocol;
  if (parsed.protocol === 'socks5' && parsed.username) {
    const relayPort = getRelayPort(parsed);
    if (relayPort) {
      effectiveHost = '127.0.0.1';
      effectivePort = relayPort;
      const debug = forceDebug || siteConfig.proxy_debug || siteConfig.socks5_debug;
      if (debug) {
        console.log(formatLogMessage('proxy', `SOCKS5 auth via local relay 127.0.0.1:${relayPort} -> ${parsed.host}:${parsed.port}`));
      }
    } else {
      // prepareSocksRelays should have started this; defensive only. The args
      // below deliberately still name the real upstream (minus credentials)
      // rather than returning []: Chromium then connects unauthenticated and
      // the upstream rejects it, which fails CLOSED. Returning [] would launch
      // the browser with no proxy at all and scan the site direct, leaking the
      // host IP that configuring a proxy exists to hide. testProxy() reports
      // this state as unreachable, so the caller skips the batch instead of
      // letting it fail URL by URL.
      console.warn(formatLogMessage('proxy', `No SOCKS5 auth relay for ${parsed.host}:${parsed.port} — call prepareSocksRelays() before the scan. Connection will fail (Chromium can't auth SOCKS).`));
    }
  }

  const args = [
    `--proxy-server=${effectiveProto}://${effectiveHost}:${effectivePort}`
  ];

  // Remote DNS: force proxy-side hostname resolution (prevents DNS leaks).
  // SOCKS5 only — it can carry a hostname to the proxy for remote
  // resolution. SOCKS4 cannot (the protocol only accepts an IPv4 address;
  // resolution must happen client-side), so applying MAP * ~NOTFOUND there
  // makes Chromium's local resolver fail with nothing able to resolve the
  // hostname — every request breaks. HTTP/HTTPS proxies resolve remotely
  // by default and need no rule.
  const remoteDns = siteConfig.proxy_remote_dns ?? siteConfig.socks5_remote_dns;
  if (parsed.protocol === 'socks5' && remoteDns !== false) {
    args.push('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1');
  } else if (parsed.protocol === 'socks4' && remoteDns === true) {
    console.warn(formatLogMessage('proxy', `proxy_remote_dns ignored: SOCKS4 cannot do proxy-side DNS resolution (use SOCKS5)`));
  }

  // Bypass list: domains that skip the proxy. Accept either an array (the
  // documented form) or a single string — a bare "localhost" used to throw
  // `bypass.join is not a function` here, in the browser-launch path. Same
  // string-or-array tolerance as the dig/whois siteConfig fields.
  const rawBypass = siteConfig.proxy_bypass || siteConfig.socks5_bypass || [];
  const bypass = Array.isArray(rawBypass) ? rawBypass : [rawBypass];
  if (bypass.length > 0) {
    args.push(`--proxy-bypass-list=${bypass.join(';')}`);
  }

  const debug = forceDebug || siteConfig.proxy_debug || siteConfig.socks5_debug;
  if (debug) {
    console.log(formatLogMessage('proxy', `[${parsed.protocol}] Args: ${args.join(' ')}`));
  }

  return args;
}

/**
 * Applies proxy authentication to a page via Puppeteer's authenticate API.
 * Must be called BEFORE page.goto().
 *
 * Returns `true` only on a successful HTTP/HTTPS page.authenticate() call.
 * Returns `false` in five distinct scenarios — callers cannot use the
 * boolean to distinguish them; treat `false` as "no further action needed
 * from this module" rather than "auth failed":
 *   - no proxy configured
 *   - proxy has no username (anonymous)
 *   - SOCKS5 with creds  -> the local relay handles upstream auth out-of-band
 *   - SOCKS4 with creds  -> genuinely unsupported (warned)
 *   - page.authenticate() threw (warned)
 *
 * @param {object} page - Puppeteer page instance
 * @param {object} siteConfig
 * @param {boolean} forceDebug
 * @returns {Promise<boolean>}
 */
async function applyProxyAuth(page, siteConfig, forceDebug = false) {
  const proxyUrl = getConfiguredProxy(siteConfig);
  if (!proxyUrl) return false;

  const parsed = parseProxyUrl(proxyUrl);
  if (!parsed || !parsed.username) return false;

  // Chromium can't authenticate SOCKS proxies, and page.authenticate() is
  // HTTP-407-only. SOCKS5+creds is handled out-of-band by the local
  // no-auth relay (prepareSocksRelays + getProxyArgs rewrite) — Chromium
  // talks no-auth to 127.0.0.1, so there's nothing for page.authenticate
  // to do here; return quietly. SOCKS4 auth (userId-only, near-extinct)
  // stays genuinely unsupported.
  if (parsed.protocol === 'socks5') {
    return false; // relay handles upstream auth
  }
  if (parsed.protocol === 'socks4') {
    console.warn(formatLogMessage('proxy', `SOCKS4 proxy auth is unsupported (use SOCKS5, which is auto-relayed, or an authenticated HTTP proxy).`));
    return false;
  }

  try {
    await page.authenticate({
      username: parsed.username,
      password: parsed.password || ''
    });

    const debug = forceDebug || siteConfig.proxy_debug || siteConfig.socks5_debug;
    if (debug) {
      // Redact the username — same policy as getProxyInfo() and the
      // socks-relay logs. debug output gets pasted into support tickets /
      // screenshots / gists; '[redacted]' keeps the "yes, creds were
      // attached" signal without disclosing what they were.
      console.log(formatLogMessage('proxy', `Auth set for [redacted]@${parsed.host}:${parsed.port}`));
    }

    return true;
  } catch (err) {
    console.warn(formatLogMessage('proxy', `Failed to set proxy auth: ${err.message}`));
    return false;
  }
}

/**
 * Tests whether the configured proxy is usable, which is not the same as the
 * upstream being up: an authenticated socks5 upstream is only reachable
 * THROUGH its local relay, so a missing relay is reported unreachable without
 * dialling the upstream at all. Everything else is a plain TCP connect to the
 * upstream host:port -- it does not complete a SOCKS or HTTP proxy handshake,
 * so it cannot tell a wrong password from a right one.
 *
 * @param {object} siteConfig
 * @param {number} timeoutMs - Connection timeout (default 5000ms)
 * @returns {Promise<object>} { reachable, latencyMs, error }
 */
async function testProxy(siteConfig, timeoutMs = 5000, attempts = 1) {
  const proxyUrl = getConfiguredProxy(siteConfig);
  if (!proxyUrl) {
    return { reachable: false, latencyMs: 0, error: 'No proxy configured' };
  }

  const parsed = parseProxyUrl(proxyUrl);
  if (!parsed) {
    return { reachable: false, latencyMs: 0, error: 'Invalid proxy URL' };
  }

  // An authenticated SOCKS5 proxy is only usable through its local relay --
  // Chromium cannot do RFC 1929 itself. With no relay started, getProxyArgs
  // points it at the bare upstream with the credentials stripped, so every
  // request is rejected at the SOCKS handshake. The upstream's TCP port is
  // still open, so the connect test below would report `reachable` and the
  // batch would proceed to fail one URL at a time with no single line saying
  // why. Report it unreachable instead, which makes the caller skip the batch
  // exactly as it does for a dead proxy. Checked before the TCP connect
  // because no amount of upstream reachability makes this configuration work.
  if (parsed.protocol === 'socks5' && parsed.username && !getRelayPort(parsed)) {
    return {
      reachable: false,
      latencyMs: 0,
      error: 'no local SOCKS5 auth relay (Chromium cannot authenticate SOCKS5; prepareSocksRelays() must run before the scan)'
    };
  }

  // One batch rides on this answer, so a SINGLE sample of a flaky upstream
  // decides the fate of every URL in it. Measured on a real admiral pass: one
  // stalled connect printed `Connection timeout` and shed 9 URLs in 6 seconds,
  // on an upstream whose dial is 0.20s and which answered normally before and
  // after. Retried only for a TRANSIENT failure -- a refused port, an
  // unroutable host or a config error gives the same answer however many times
  // it is asked, and paying 3x the timeout to re-learn it would delay the skip
  // the caller is right to make.
  const total = Math.max(1, Math.floor(Number(attempts) || 1));
  let last = null;
  for (let attempt = 1; attempt <= total; attempt++) {
    last = await dialOnce(parsed, timeoutMs, attempt, total);
    if (last.reachable || !last.transient) return last;
    if (attempt < total) await preflightPause(PREFLIGHT_RETRY_DELAY_MS);
  }
  return last;
}

// Gap between pre-flight attempts. Short on purpose: the stall measured was
// multi-second against a 0.20s norm, so the next attempt wants to land while
// the batch is still worth running, not after a backoff longer than the dial
// it is retrying.
const PREFLIGHT_RETRY_DELAY_MS = 500;

// A local sleep rather than lib/cloudflare.js's fastTimeout: the proxy layer
// has no other reason to require the Cloudflare module, and this is one timer.
// Deliberately NOT unref'd. The first version was, by analogy with the relay's
// watchdogs, and it made the process EXIT mid-retry: an unref'd timer is not a
// reason to keep the loop alive, so when this pause is the only pending handle
// Node leaves with code 0 and the awaiting caller never resumes. A scan masks
// it (a browser holds handles of its own); a thin caller does not -- caught by
// the suite exiting silently after one check. 500ms, bounded, during a
// pre-flight the caller is already waiting on, so holding the loop costs
// nothing.
function preflightPause(ms) {
  return new Promise((resolve) => { setTimeout(resolve, ms); });
}

/**
 * One TCP connect to the proxy's host:port. Resolves (never rejects) with
 * { reachable, latencyMs, error, transient } — `transient` is what tells
 * testProxy whether asking again could give a different answer.
 */
function dialOnce(parsed, timeoutMs, attempt, total) {
  const start = Date.now();

  return new Promise((resolve) => {
    const socket = new net.Socket();

    const onError = (err) => {
      socket.destroy();
      const waited = Date.now() - start;
      // A bare "Connection timeout" sheds the whole batch and says nothing a
      // reader can act on: not how long it waited, not the errno, and not
      // whether our own relay was saturated at that moment. Measured on a real
      // admiral pass, this line lost 9 URLs in 6 seconds while the upstream's
      // normal dial was 0.2s -- which the enriched form makes obvious.
      const code = err.code ? ` ${err.code}` : '';
      let occupancy = '';
      try {
        const relays = getSocksRelayStats() || [];
        if (relays.length) {
          occupancy = ' — relay now: ' + relays
            .map(r => `${r.key} ${r.openTunnels}/${r.maxTunnels || '∞'} tunnel(s) in use, ${r.queueDepth} queued`)
            .join('; ');
        }
      } catch (_) { /* diagnostics must never mask the error being reported */ }
      // A stall, a reset or a temporary resolver failure can differ on the next
      // ask; a refused port or an unroutable host cannot. ETIMEDOUT covers the
      // OS giving up, 'Connection timeout' our own socket.setTimeout firing
      // first -- which is the one that shed the batch, since 5s is well inside
      // the kernel's own SYN budget.
      const transient = err.message === 'Connection timeout' ||
        ['ETIMEDOUT', 'ECONNRESET', 'EPIPE', 'EAI_AGAIN'].includes(err.code);
      const tries = total > 1 ? `, attempt ${attempt}/${total}` : '';
      resolve({
        reachable: false,
        transient,
        latencyMs: waited,
        error: `${err.message}${code} after ${waited}ms (limit ${timeoutMs}ms${tries})${occupancy}`
      });
    };

    socket.setTimeout(timeoutMs);
    socket.on('error', onError);
    socket.on('timeout', () => onError(new Error('Connection timeout')));

    socket.connect(parsed.port, parsed.host, () => {
      const latency = Date.now() - start;
      socket.destroy();
      resolve({ reachable: true, transient: false, latencyMs: latency, error: null });
    });
  });
}

/**
 * Attribute a proxy-layer request failure to the end of the connection that
 * caused THIS failure. A local proxy_max_tunnels queue timeout and a failed
 * upstream dial both answer the relay's client with SOCKS reply 0x05, so
 * Chromium renders them identically as ERR_SOCKS_CONNECTION_FAILED and the
 * caller cannot tell them apart from the error alone.
 *
 * LIVE occupancy outranks the cumulative counters, and that ordering is the
 * whole point. Measured on a real admiral pass: the run's totals stood at 37
 * upstream failures against 16 local sheds, so a totals-only verdict said
 * "check the UPSTREAM" — while the page being reported had just lost its main
 * document to the local queue at 80/80 tunnels in use with 9 still waiting.
 * Totals describe the run; a full pool with a queue describes the request.
 *
 * @param {Array} [relaysOverride] relay stats to read instead of the live ones
 * @returns {string} one line of advice, leading with the implicated end
 */
function describeProxyFailureCause(relaysOverride) {
  let relays = relaysOverride;
  if (!Array.isArray(relays)) {
    try { relays = getSocksRelayStats() || []; } catch (_) { relays = []; }
  }
  if (!relays.length) {
    return 'Check: is the proxy running? Are credentials correct? Is the target reachable from the proxy?';
  }

  const local = relays.reduce((n, r) => n + (r.queueTimeouts || 0), 0);
  const upstream = relays.reduce((n, r) => n + (r.errors || 0), 0);
  const gauge = relays
    .map(r => `${r.key} via 127.0.0.1:${r.port} — ${r.openTunnels}/${r.maxTunnels || '∞'} tunnel(s) in use, ${r.queueDepth} queued, ${r.queueTimeouts} shed by the local cap, ${r.errors} upstream open failure(s)`)
    .join('; ');

  // Saturated RIGHT NOW: the pool is at its cap and opens are still waiting,
  // so this request either queued or was shed by the gate, whatever the run's
  // totals say.
  const saturated = relays.filter(r => r.maxTunnels > 0 && r.openTunnels >= r.maxTunnels && r.queueDepth > 0);
  if (saturated.length) {
    return `Check the LOCAL cap first — the pool is FULL as this failed (${saturated.map(r => `${r.key} ${r.openTunnels}/${r.maxTunnels}, ${r.queueDepth} queued`).join('; ')}), so this request waited on proxy_max_tunnels rather than on the upstream. Raise proxy_max_tunnels toward what the provider actually grants, or lower max_concurrent_sites so slots free sooner. Relay now: ${gauge}`;
  }

  const lead = local > upstream
    ? `Check the LOCAL cap first — ${local} open(s) shed by proxy_max_tunnels vs ${upstream} upstream failure(s) so far. Raise proxy_max_tunnels toward what the provider actually grants, or lower max_concurrent_sites so slots free sooner`
    : `Check the UPSTREAM first — ${upstream} upstream open failure(s) vs ${local} shed by the local cap so far. Is the proxy running, are the credentials right, is the target reachable from it, and is the account past its concurrent-tunnel quota`;
  return `${lead}. Relay now: ${gauge}`;
}

/**
 * Returns human-readable proxy info string for logging. The auth portion
 * is REDACTED -- previously the username was emitted verbatim, which
 * meant any error log line carrying this value (see nwss.js's
 * ERR_SOCKS_CONNECTION_FAILED handler) leaked the proxy username to
 * stderr / support tickets / screenshots. Password was already absent
 * here. We keep an explicit `[redacted]@` marker when auth was configured
 * so the reader still knows "yes, credentials were attached" without
 * disclosing what they were.
 *
 * @param {object} siteConfig
 * @returns {string}
 */
function getProxyInfo(siteConfig) {
  const proxyUrl = getConfiguredProxy(siteConfig);
  if (!proxyUrl) return 'none';

  const parsed = parseProxyUrl(proxyUrl);
  if (!parsed) return 'invalid';

  const auth = parsed.username ? '[redacted]@' : '';
  return `${parsed.protocol}://${auth}${parsed.host}:${parsed.port}`;
}

/**
 * Stable identity of the proxy a site needs, for grouping tasks onto one
 * browser instance (`--proxy-server` is browser-wide, so one browser can serve
 * only one of these). '' means a direct connection.
 *
 * NOT interchangeable with getProxyInfo(): that is a DISPLAY string and renders
 * credentials as a literal '[redacted]@', so two sites differing only in
 * password share it. Grouping on that put both on one browser pointed at
 * whichever relay was built first, authenticating the second site's traffic
 * with the first site's credentials -- the same defect `upstreamKey` fixed
 * inside socks-relay, which this layer could silently undo. The password is
 * carried as upstreamKey's hash, never in cleartext.
 *
 * Do NOT print this: it holds the username verbatim. getProxyInfo() is the
 * redacted form for logs, and the two must stay separate -- deriving one from
 * the other's shape is what leaked the username from the relay teardown line.
 *
 * @param {object} siteConfig
 * @returns {string} '' when no proxy, 'invalid' when the URL cannot be parsed
 */
function getProxyIdentity(siteConfig) {
  const proxyUrl = getConfiguredProxy(siteConfig);
  if (!proxyUrl) return '';

  const parsed = parseProxyUrl(proxyUrl);
  // Group every unparseable proxy together: getProxyArgs returns [] for them,
  // so they genuinely all share one browser configuration (a direct one). They
  // are kept distinct from '' so the warn still fires per batch rather than
  // being silently folded in with sites that asked for no proxy at all.
  if (!parsed) return 'invalid';

  // The protocol is part of the identity because it is part of the arg:
  // socks5:// and socks4:// to the same host:port are different browsers.
  return `${parsed.protocol}://${upstreamKey(parsed)}`;
}

// getModuleInfo() / PROXY_MODULE_VERSION / SUPPORTED_PROTOCOLS / and now
// getConfiguredProxy removed from exports -- zero external callers (mirrors
// the same trim done in lib/cloudflare.js). SUPPORTED_PROTOCOLS and
// getConfiguredProxy stay as module-local since parseProxyUrl /
// needsProxy / prepareSocksRelays / getProxyArgs use them.

module.exports = {
  parseProxyUrl,
  needsProxy,
  prepareSocksRelays,
  closeAllSocksRelays,
  getProxyArgs,
  applyProxyAuth,
  testProxy,
  getProxyInfo,
  getProxyIdentity,
  getSocksRelayStats,
  describeProxyFailureCause
};