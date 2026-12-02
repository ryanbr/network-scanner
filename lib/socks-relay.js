/**
 * Local no-auth SOCKS5 relay for authenticated SOCKS5 upstreams.
 *
 * Chromium cannot authenticate SOCKS5 proxies (crbug.com/256785 — it only
 * implements the no-auth method 0x00; credentials in --proxy-server are
 * discarded, and page.authenticate() is HTTP-407-only so it can't help —
 * SOCKS auth happens at the TCP handshake before any HTTP).
 *
 * Workaround: run an in-process no-auth SOCKS5 server bound to 127.0.0.1.
 * Chromium connects to it without auth (which it CAN do); for each
 * connection we open an authenticated tunnel to the real upstream via the
 * `socks` package (RFC 1929 user/pass) and pipe the two together. Domain
 * address types are forwarded as hostnames so remote DNS still works
 * end-to-end (no DNS leak).
 *
 * Relays are keyed by upstream identity and reused. closeAllRelays() must
 * be called on scan exit / signal so listening sockets don't leak.
 */

const net = require('net');
const crypto = require('crypto');
const { SocksClient } = require('socks');
const { formatLogMessage, messageColors } = require('./colorize');
const SOCKS_RELAY_TAG = messageColors.processing('[socks-relay]');

// upstreamKey -> {
//   server: net.Server,                  // listening on 127.0.0.1:port
//   port: number,                        // OS-assigned local port
//   activeSockets: Set<net.Socket>,      // live client sockets (Chromium side)
//   errors: number                       // cumulative upstream-connect failures
// }
const _relays = new Map();

// Warn (never block) once the relay count gets high. One relay is started per
// distinct upstream credential set -- host, port, username AND password -- so a
// provider that rotates a session token in the password yields one loopback
// listener per site. That is correct (sharing across credentials silently
// authenticated with the wrong ones), but each relay costs a listening socket
// plus file descriptors that compete with Chrome's: comfortable against a Linux
// default of 1024+, tight against macOS's default soft limit of 256. A normal
// config needs 1-5 relays, so 64 means per-site credentials at scale or a config
// mistake -- worth saying, not worth failing a scan over.
const RELAY_COUNT_WARN = 64;
let _relayCountWarned = false;

// upstreamKey -> Promise<port> currently initialising. Singleflight guard for
// ensureRelay so two concurrent callers for the same upstream share one
// in-flight init instead of both creating servers and racing to _relays.set,
// where the loser's server would be orphaned (listening forever, never
// closed by closeAllRelays). Not triggered by current usage (proxy.js's
// prepareSocksRelays uses a sequential await loop) but cheap defence
// against future callers that don't know to serialise. Mirrors the
// pendingDigLookups / pendingWhoisLookups pattern in lib/nettools.js.
const _pendingRelays = new Map();

function upstreamKey(u) {
  // The PASSWORD is part of the upstream's identity, not just the username.
  // Without it, two site configs pointing at the same host:port with the same
  // user but different passwords shared one relay, and that relay authenticated
  // upstream with whichever credentials created it first -- measured: both got
  // the same relay port while a different username correctly got its own.
  // Silent, and wrong in two realistic cases: credentials rotated for some sites
  // but not others, and providers that encode a session/rotation token in the
  // password with a constant username, where per-site rotation would collapse
  // onto the first session.
  //
  // Hashed, so no credential sits in a Map key that can reach stats output or a
  // heap dump. 12 hex chars is ample to separate a handful of upstreams; this is
  // a dedup key, not a security boundary.
  const pw = u.password
    ? crypto.createHash('sha256').update(String(u.password)).digest('hex').slice(0, 12)
    : 'nopass';
  return `${u.host}:${u.port}:${u.username || ''}:${pw}`;
}

/**
 * Handle one Chromium->relay connection: minimal SOCKS5 server handshake,
 * then an authenticated upstream tunnel, then bidirectional pipe.
 */
// Bail on a client that connects and never completes SOCKS5 negotiation.
// Generous enough for a Chromium loopback handshake (microseconds), short
// enough to catch a stalled / half-open client before the OS TCP keepalive
// notices (default ~2 hours on Linux).
const HANDSHAKE_TIMEOUT_MS = 10000;

// Cap pre-piping buffer growth. A real SOCKS5 greeting+request is well
// under 300 bytes; absorbing more before the watchdog fires lets a hostile
// or buggy local process drip-feed garbage to pin memory for up to 10s.
// 4096 is the next clean ceiling above any realistic handshake and matches
// typical TCP receive-buffer batches.
const MAX_HANDSHAKE_BYTES = 4096;

// Cap simultaneous local connections per relay. If Chromium opens more than
// this (prefetch-heavy site, fetch-retry loop), excess gets refused at the
// TCP-accept layer, which Chromium's HTTP retry logic handles cleanly. The
// alternative (no cap) is excess tunnels opening to the upstream and the
// provider silently dropping them past its concurrent-tunnel quota — looks
// to the scan like random missed requests.
const MAX_LOCAL_CONNECTIONS = 256;

// On closeAllRelays, give in-flight tunnels this long to drain their
// response data into Chromium before force-destroying. Without it, SIGINT
// mid-scan loses any upstream bytes that hadn't yet hit Puppeteer's
// response listener, leaving incomplete entries in results.json.
const DRAIN_TIMEOUT_MS = 2000;

// How long a tunnel open may sit queued behind `proxy_max_tunnels` before it
// is failed instead. Matches the SocksClient connect timeout below, so a
// queued request cannot wait longer than one that got a slot immediately --
// without it a client whose slot never frees would hang with no watchdog,
// since the handshake watchdog is disarmed once negotiation completes.
const TUNNEL_QUEUE_TIMEOUT_MS = 20000;

// Gate concurrent upstream tunnels per relay, opt-in via `proxy_max_tunnels`.
// Providers cap concurrent tunnels per account, and past the cap they do not
// refuse cleanly: measured against one, 150 simultaneous opens gave 100
// granted, 40 connections closed mid-handshake (which `socks` reports as
// "SocksClient internal error (this should not happen)") and 10 replies whose
// REP byte is outside RFC 1928's 0-8, which it reports as "rejected
// connection - undefined". Chromium sees ERR_SOCKS_CONNECTION_FAILED, and when
// the shed request is a page's main document the page is simply lost.
// Queueing keeps the relay under the cap so the provider never sheds.
//
// Resolves true when a slot is held, false on timeout (caller fails the
// request). Unlimited when maxTunnels is unset, which is the default: no
// counting, no queue, behaviour identical to before.
//
// A client that disappears while queued stays in the list: cleanup() cannot
// see its waiter, so the entry is woken or timed out like any other. That is
// self-correcting rather than a leak -- the woken handler finds `settled` and
// releases the slot straight to the next waiter -- at the cost of one
// event-loop hop, which is why no bookkeeping is added to avoid it.
//
// Note the wait STACKS with the dial: a queued open can spend up to
// TUNNEL_QUEUE_TIMEOUT_MS here and then the SocksClient timeout below, so a
// page's main document can burn more of its navigation budget than the dial
// timeout alone suggests. Measured at cap 80 on a real config this cost 22s of
// wall clock and lost no page, so the constant is left matching the dial;
// shortening it would fail doomed requests sooner and is untested tuning.
function acquireTunnel(relay) {
  if (!relay.maxTunnels) return Promise.resolve(true);
  if (relay.openTunnels < relay.maxTunnels) { relay.openTunnels++; return Promise.resolve(true); }
  return new Promise((resolve) => {
    const waiter = {};
    waiter.timer = setTimeout(() => {
      const i = relay.waiters.indexOf(waiter);
      if (i !== -1) relay.waiters.splice(i, 1);
      resolve(false);
    }, TUNNEL_QUEUE_TIMEOUT_MS);
    // A pending queue timer must not hold the process alive past teardown.
    if (typeof waiter.timer.unref === 'function') waiter.timer.unref();
    // The slot is taken HERE, by the waker, not by the woken caller: between
    // release and the resolved promise running there would otherwise be a
    // window where openTunnels is below the cap and a fresh caller could take
    // the slot the queue was just handed, letting the relay exceed the cap.
    waiter.wake = () => { clearTimeout(waiter.timer); relay.openTunnels++; resolve(true); };
    relay.waiters.push(waiter);
  });
}

// Release a held slot and hand it to the oldest waiter. Called from cleanup(),
// which is idempotent, and only when a slot was actually acquired -- one
// release per acquire, or the gate drifts and eventually blocks everything.
function releaseTunnel(relay) {
  if (!relay.maxTunnels) return;
  relay.openTunnels--;
  const waiter = relay.waiters.shift();
  if (waiter) waiter.wake();
}

function handleClient(client, upstream, forceDebug, relay) {
  let phase = 'greeting';
  let buf = Buffer.alloc(0);
  let upstreamSock = null;
  let settled = false;
  // Whether this connection holds a `proxy_max_tunnels` slot, so cleanup
  // releases exactly what it took (and nothing when the gate is off).
  let slotHeld = false;
  // Handshake-phase watchdog handle. Assigned after cleanup is declared so
  // both references in this scope resolve unambiguously.
  let handshakeTimer = null;

  const cleanup = () => {
    if (settled) return;
    settled = true;
    if (handshakeTimer) { clearTimeout(handshakeTimer); handshakeTimer = null; }
    if (slotHeld) { slotHeld = false; releaseTunnel(relay); }
    try { client.destroy(); } catch (_) {}
    if (upstreamSock) { try { upstreamSock.destroy(); } catch (_) {} }
  };

  // Bail on a client that connects and never completes SOCKS5 negotiation
  // (stalled / half-open / non-SOCKS protocol). Without this, such a socket
  // sits in activeSockets until the OS TCP keepalive notices — default
  // ~2 hours on Linux. unref'd so a pending watchdog never holds the
  // process alive after closeAllRelays().
  handshakeTimer = setTimeout(() => {
    if (phase !== 'piping') {
      if (forceDebug) {
        console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} handshake timeout (phase=${phase}) — closing`));
      }
      cleanup();
    }
  }, HANDSHAKE_TIMEOUT_MS);
  if (typeof handshakeTimer.unref === 'function') handshakeTimer.unref();

  const onData = async (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    // Reject oversize pre-piping buffers before the 10s watchdog. Sends
    // a protocol-appropriate failure reply per phase so a misbehaving but
    // RFC-aware client gets a clean signal rather than a raw connection
    // drop. Skipped once piping starts (buf is nulled then anyway).
    if (phase !== 'piping' && buf.length > MAX_HANDSHAKE_BYTES) {
      if (forceDebug) {
        console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} handshake oversize (${buf.length} bytes, phase=${phase}) — closing`));
      }
      if (phase === 'greeting') {
        try { client.write(Buffer.from([0x05, 0xFF])); } catch (_) {} // no acceptable methods
      } else if (phase === 'request') {
        failReply(client, 0x01); // general SOCKS server failure
      }
      return cleanup();
    }
    try {
      if (phase === 'greeting') {
        // [0x05, NMETHODS, METHODS...]
        if (buf.length < 2) return;
        const nMethods = buf[1];
        if (buf.length < 2 + nMethods) return;
        const offered = buf.subarray(2, 2 + nMethods);
        buf = buf.subarray(2 + nMethods);
        // We only speak no-auth (0x00) to the local client. Chromium always
        // offers it; if a client somehow didn't, reply "no acceptable
        // methods" rather than violate the protocol by selecting unoffered.
        if (!offered.includes(0x00)) {
          try { client.write(Buffer.from([0x05, 0xFF])); } catch (_) {}
          return cleanup();
        }
        client.write(Buffer.from([0x05, 0x00])); // select "no auth"
        phase = 'request';
      }

      if (phase === 'request') {
        // [0x05, CMD, 0x00, ATYP, ADDR..., PORT(2 BE)]
        if (buf.length < 4) return;
        if (buf[0] !== 0x05) { failReply(client, 0x01); return cleanup(); }
        const cmd = buf[1];
        const atyp = buf[3];
        let host, port, hdrLen;

        if (atyp === 0x01) {                 // IPv4
          if (buf.length < 10) return;
          host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
          port = buf.readUInt16BE(8);
          hdrLen = 10;
        } else if (atyp === 0x03) {          // domain
          if (buf.length < 5) return;
          const dLen = buf[4];
          if (buf.length < 7 + dLen) return;
          host = buf.subarray(5, 5 + dLen).toString('utf8');
          port = buf.readUInt16BE(5 + dLen);
          hdrLen = 7 + dLen;
        } else if (atyp === 0x04) {          // IPv6
          if (buf.length < 22) return;
          const seg = [];
          for (let i = 0; i < 16; i += 2) seg.push(buf.readUInt16BE(4 + i).toString(16));
          host = seg.join(':');
          port = buf.readUInt16BE(20);
          hdrLen = 22;
        } else {
          failReply(client, 0x08);            // address type not supported
          return cleanup();
        }

        if (cmd !== 0x01) {                    // only CONNECT
          failReply(client, 0x07);
          return cleanup();
        }

        // Hand the stream to .pipe() from here. Pause + detach this handler
        // so a data event during the upstream connect can't re-enter.
        phase = 'connecting';
        client.pause();
        client.off('data', onData);
        // Disarm the handshake watchdog now (not later at 'piping'). The
        // client has completed its SOCKS5 negotiation; the remaining wait
        // is on SocksClient.createConnection (which has its own 20s
        // timeout below). Without this, if the upstream connect takes
        // longer than HANDSHAKE_TIMEOUT_MS (10s) but less than 20s, the
        // watchdog fires cleanup mid-await — destroying the client and
        // setting settled=true — then the upstream connect resolves into
        // a fresh socket that cleanup() can no longer destroy (settled
        // guard short-circuits), orphaning an open TCP connection until
        // OS-level timeout or remote close.
        if (handshakeTimer) { clearTimeout(handshakeTimer); handshakeTimer = null; }
        const early = buf.subarray(hdrLen);   // any bytes after the request header
        buf = null;

        // Wait for a tunnel slot when the gate is on. Placed before the dial,
        // because the point is to not hand the provider more simultaneous
        // opens than it will grant.
        if (!(await acquireTunnel(relay))) {
          // Only count it against the relay if the client was still waiting
          // for this tunnel. A client that went away while queued times out
          // here too, and counting that as a failed upstream open would
          // overstate the damage in the end-of-run summary -- nothing was
          // dialled and nobody was waiting for it.
          if (!settled) relay.queueTimeouts++;
          const gauge = `${relay.openTunnels}/${relay.maxTunnels} tunnel(s) in use, ${relay.waiters.length} still queued`;
          if (forceDebug) {
            console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} tunnel queue timeout after ${TUNNEL_QUEUE_TIMEOUT_MS}ms at the ${relay.maxTunnels}-tunnel limit (${host}:${port}) — ${gauge}`));
          } else if (!relay.reported.queue) {
            // Warn, not debug: a shed open is a request that never left the
            // machine, and Chromium renders it as ERR_SOCKS_CONNECTION_FAILED,
            // indistinguishable from a dead upstream. Saying WHICH end shed it,
            // once, is the difference between tuning proxy_max_tunnels and
            // chasing the provider.
            relay.reported.queue = true;
            console.warn(formatLogMessage('warn', `${SOCKS_RELAY_TAG} a request was shed by the LOCAL proxy_max_tunnels queue after ${TUNNEL_QUEUE_TIMEOUT_MS}ms — ${gauge}; the upstream was never dialled. Later ones are counted for the end-of-run summary; --debug names each one's destination.`));
          }
          failReply(client, 0x05);             // connection refused
          return cleanup();
        }
        slotHeld = true;
        // A client that went away while queued: cleanup already ran and
        // released the slot we just took, so stop here rather than dial.
        if (settled) { slotHeld = false; releaseTunnel(relay); return; }

        let info;
        try {
          info = await SocksClient.createConnection({
            proxy: {
              host: upstream.host,
              port: upstream.port,
              type: 5,
              userId: upstream.username,
              password: upstream.password || '',
            },
            command: 'connect',
            destination: { host, port },
            timeout: 20000,
          });
        } catch (e) {
          // Bump the per-relay error counter (exposed via getRelayStats)
          // so post-scan diagnostics can see "X of N upstream connects
          // failed" without re-running with forceDebug.
          relay.errors++;
          if (forceDebug) {
            console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} upstream connect failed (${host}:${port}): ${e.message}`));
          } else if (!relay.reported.dial) {
            // The other end of the same symptom: the upstream refused, dropped
            // or timed out the dial. Reported once for the same reason as the
            // queue case above, and carrying the dial's own message because
            // "rejected connection - undefined" and "SocksClient internal
            // error" are what a provider past its quota actually returns.
            relay.reported.dial = true;
            console.warn(formatLogMessage('warn', `${SOCKS_RELAY_TAG} an UPSTREAM tunnel open failed at ${relay.display}: ${e.message} — ${relay.openTunnels}/${relay.maxTunnels || '∞'} tunnel(s) in use. Later ones are counted for the end-of-run summary; --debug names each one's destination.`));
          }
          failReply(client, 0x05);             // connection refused
          return cleanup();
        }

        upstreamSock = info.socket;
        // Safety net: if cleanup() ran while we were awaiting the upstream
        // connect, settled is true and cleanup's settled guard would
        // short-circuit a future call, orphaning this freshly-connected
        // upstream socket — so destroy it here directly. Reachable when the
        // client emits 'error' or 'close' during the await (both wired to
        // cleanup at handler setup), e.g. Chromium disconnects mid-connect.
        if (settled) {
          try { upstreamSock.destroy(); } catch (_) {}
          return;
        }
        try { upstreamSock.setNoDelay(true); } catch (_) {}
        // Catch silently-dead upstreams (NAT timeout, mobile-tower drop,
        // proxy crash without FIN/RST) faster than the default ~2-hour
        // Linux idle. setKeepAlive(true, 60000) sets TCP_KEEPIDLE only —
        // the kernel still uses tcp_keepalive_intvl/tcp_keepalive_probes
        // for the probe phase, so total detection is ~60s idle + N probes
        // (default 9 × 75s on Linux) ≈ 12 minutes. Big improvement over
        // 2h, not the 60s the bare argument suggests. Client-side keep-
        // alive is omitted — same kernel, OS surfaces death immediately.
        try { upstreamSock.setKeepAlive(true, 60000); } catch (_) {}
        upstreamSock.on('error', cleanup);
        upstreamSock.on('close', cleanup);
        // client 'error' and 'close' are wired once at handler setup (bottom
        // of handleClient) and cover all phases — not re-attached here.

        // SOCKS5 success (BND.ADDR 0.0.0.0:0 — Chromium ignores it for CONNECT)
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        if (early && early.length) upstreamSock.write(early);
        client.pipe(upstreamSock);
        upstreamSock.pipe(client);
        client.resume();
        phase = 'piping';
        // (handshakeTimer was already disarmed at the 'connecting'
        // transition above; no second clearTimeout needed.)
      }
    } catch (e) {
      if (forceDebug) {
        console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} handler error: ${e.message}`));
      }
      cleanup();
    }
  };

  client.on('data', onData);
  client.on('error', cleanup);
  // Attach 'close' HERE (not after piping starts) so it covers the whole
  // lifetime, including the up-to-20s upstream-connect await. A client that
  // disconnects cleanly mid-connect now sets settled=true, letting the
  // post-connect `if (settled)` net destroy the freshly-opened upstream
  // socket instead of piping into a dead client; and a close mid-handshake
  // clears the watchdog immediately rather than leaving it to fire later.
  client.on('close', cleanup);
}

// SOCKS5 failure reply (valid only before piping starts).
function failReply(client, code) {
  try { client.write(Buffer.from([0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch (_) {}
}

/**
 * Ensure a relay exists for the given upstream; returns its local port.
 * Idempotent — repeated calls for the same upstream reuse one relay.
 *
 * @param {{host:string,port:number,username:string,password:string}} upstream
 * @param {boolean} forceDebug
 * @param {number} [maxTunnels=0] cap on CONCURRENT upstream tunnels; opens past
 *   it queue (and fail after TUNNEL_QUEUE_TIMEOUT_MS). 0 = unlimited.
 * @returns {Promise<number>} local 127.0.0.1 port the relay listens on
 */
async function ensureRelay(upstream, forceDebug = false, maxTunnels = 0) {
  const key = upstreamKey(upstream);
  const existing = _relays.get(key);
  if (existing) {
    // One relay serves every site with these credentials, and the provider's
    // cap is per account, so the strictest request wins rather than whichever
    // site happened to create the relay.
    if (maxTunnels > 0 && (!existing.maxTunnels || maxTunnels < existing.maxTunnels)) {
      existing.maxTunnels = maxTunnels;
    }
    return existing.port;
  }

  // Singleflight: if another caller is already initialising this upstream,
  // ride its promise instead of starting a parallel init. Prevents the
  // race where two concurrent callers both pass the _relays.get(key) check
  // above, both create servers, and the second _relays.set(key, ...) below
  // orphans the first server (listening forever, never closed).
  if (_pendingRelays.has(key)) return _pendingRelays.get(key);

  // Most authenticated SOCKS5 servers reject empty-password auth at the
  // RFC 1929 handshake; without this warn, the misconfig surfaces only
  // per-request inside forceDebug-gated logs (silent in production).
  // Fire once per unique upstream (after the existing-relay short-circuit
  // above) so repeated calls don't spam.
  if (upstream.username && !upstream.password) {
    console.warn(formatLogMessage('warn', `${SOCKS_RELAY_TAG} upstream ${upstream.host}:${upstream.port} has username but no password — RFC 1929 auth will likely fail`));
  }

  // .finally() (not try/finally inside the IIFE) so the cleanup is
  // scheduled in a microtask, guaranteed to run AFTER the _pendingRelays.set
  // below. If the cleanup were a try/finally inside an async IIFE and the
  // body threw SYNCHRONOUSLY (before its first await), the finally would
  // run SYNC before the implicit rejected promise was returned, _pendingRelays
  // wouldn't be set yet, the delete would no-op, and then the outer .set
  // would register a permanent rejected entry that future callers would
  // await forever. The current body has no realistic sync-throw paths
  // (net.createServer / Set / object literal don't throw), but defensive.
  const initPromise = (async () => {
    const activeSockets = new Set();
    // Single mutable state object referenced by both the connection handler
    // (writes .errors) and _relays / getRelayStats (read both). Server +
    // port assigned after listen() completes; declared up-front so the
    // closure below can close over `relayEntry` and pass it to handleClient.
    // `display` is what getRelayStats and closeAllRelays BOTH report: host:port
    // only. Its own field so redaction never depends on how many segments the
    // key has. It is not interchangeable with stripping the key's last segment:
    // once the password hash was appended that form stripped the HASH, leaving
    // the username -- which is exactly what closeAllRelays printed until both
    // call sites were moved onto this field.
    const relayEntry = {
      server: null, port: null, activeSockets, errors: 0,
      display: `${upstream.host}:${upstream.port}`,
      // Concurrent-tunnel gate (opt-in; 0/undefined = unlimited, the default).
      maxTunnels: maxTunnels > 0 ? maxTunnels : 0,
      openTunnels: 0,
      waiters: [],
      // Counted apart from `errors` on purpose. A dial that failed means the
      // upstream refused or vanished; a queue timeout means OUR cap was the
      // binding constraint and the upstream was never asked. Pooling them made
      // the end-of-run summary advise checking the provider's quota and
      // credentials when 107 of 108 failures were the local gate -- advice
      // pointing at the wrong end of the connection.
      queueTimeouts: 0,
      // One non-debug line per CAUSE per relay. Every shed open is counted and
      // reported in the end-of-run summary, but a run that loses pages wants to
      // know WHICH end shed them while it is still running, and production runs
      // do not pass --debug. First occurrence of each cause speaks; the rest
      // stay counted, so a saturated relay cannot spam 172 warnings.
      reported: { queue: false, dial: false }
    };

    const server = net.createServer((clientSock) => {
      // Disable Nagle: page scanning is full of small-packet phases (per-origin
      // TLS handshakes, small XHR/API calls, the SOCKS handshake itself).
      // Nagle + delayed-ACK adds ~40ms stalls on those; relays should not.
      try { clientSock.setNoDelay(true); } catch (_) {}
      activeSockets.add(clientSock);
      clientSock.on('close', () => activeSockets.delete(clientSock));
      handleClient(clientSock, upstream, forceDebug, relayEntry);
    });

    // Shed excess connections at the TCP-accept layer instead of letting them
    // all proceed to open authenticated tunnels (which the upstream provider
    // may silently drop past its quota).
    server.maxConnections = MAX_LOCAL_CONNECTIONS;

    await new Promise((resolve, reject) => {
      const onErr = (e) => reject(e);
      server.once('error', onErr);
      server.listen(0, '127.0.0.1', () => {
        server.removeListener('error', onErr);
        // Keep a listener so a late server error doesn't crash the process.
        server.on('error', (e) => {
          if (forceDebug) console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} server error: ${e.message}`));
        });
        resolve();
      });
    });

    relayEntry.server = server;
    relayEntry.port = server.address().port;
    _relays.set(key, relayEntry);
    // NOT suppressed by --silent, unlike the "--cdp does nothing without
    // --debug" notice in lib/cdp.js. That one reports a flag having no effect,
    // which a quiet run can reasonably not care about; this reports approaching
    // a file-descriptor limit that can make the scan fail, which a quiet run
    // still needs. The divergence is deliberate -- recorded so it does not get
    // "made consistent" in either direction by accident.
    if (_relays.size >= RELAY_COUNT_WARN && !_relayCountWarned) {
      _relayCountWarned = true;
      console.warn(formatLogMessage('warn', `${SOCKS_RELAY_TAG} ${_relays.size} local SOCKS5 auth relays are open (one per distinct proxy credential set). Each holds a listening socket and file descriptors that compete with Chrome's; if that was not intended, check whether your configs vary the proxy password per site.`));
    }
    const port = relayEntry.port;
    if (forceDebug) {
      // auth status is kept as a presence flag only -- previously printed
      // the raw username, which leaked into shared debug output (support
      // tickets, screenshots, gists). Same redaction policy as the
      // proxy.js getProxyInfo() change.
      const authTag = upstream.username ? ' (auth: [redacted])' : ' (no auth)';
      const gateTag = relayEntry.maxTunnels ? `, max ${relayEntry.maxTunnels} concurrent tunnel(s)` : '';
      console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} 127.0.0.1:${port} -> ${upstream.host}:${upstream.port}${authTag}${gateTag}`));
    }
    return port;
  })().finally(() => {
    _pendingRelays.delete(key);
  });

  _pendingRelays.set(key, initPromise);
  return initPromise;
}

/**
 * Sync lookup of an already-started relay's port. Returns null if no relay
 * has been started for this upstream (caller should have called ensureRelay
 * upfront).
 */
function getRelayPort(upstream) {
  const r = _relays.get(upstreamKey(upstream));
  return r ? r.port : null;
}

/**
 * Snapshot of active relays for diagnostics. Returns an array of
 * { key, port, activeConnections, errors, queueTimeouts, maxTunnels, openTunnels,
 * queueDepth } — `key` is the relay's own
 * `display` field (host:port), the single redaction source shared with
 * closeAllRelays. `errors` is the cumulative count of failed
 * upstream-tunnel opens for the relay's lifetime. Useful for answering
 * "is my proxy slow because the upstream is saturated, or because the
 * scan is opening too many parallel tunnels?" without enabling forceDebug.
 */
function getRelayStats() {
  const stats = [];
  for (const r of _relays.values()) {
    stats.push({
      key: r.display,                   // host:port only; never derived from the key's shape
      port: r.port,
      activeConnections: r.activeSockets.size,
      errors: r.errors,
      queueTimeouts: r.queueTimeouts,
      maxTunnels: r.maxTunnels,
      // LIVE occupancy, as distinct from the cumulative counters above. A
      // failing request wants to know what the gate looked like at the moment
      // it failed -- cumulative totals cannot answer "was the pool full just
      // now?", which is the question that separates our cap from the upstream.
      openTunnels: r.openTunnels,
      queueDepth: r.waiters.length
    });
  }
  return stats;
}

/**
 * Tear down every relay. Stops accepting new connections, gives in-flight
 * tunnels up to DRAIN_TIMEOUT_MS (2s) to flush remaining response bytes
 * into Chromium / Puppeteer, then force-destroys any stragglers. Safe to
 * call multiple times (subsequent calls iterate an empty _relays Map).
 */
async function closeAllRelays(forceDebug = false) {
  // Reset the high-count notice with the relays it described, so a later
  // scan phase that rebuilds them is judged on its own count.
  _relayCountWarned = false;
  // Wait for any in-flight ensureRelay inits to finish before snapshotting
  // _relays. Without this, a relay whose listen() completes AFTER our
  // iteration starts would land in _relays unowned by closeAllRelays —
  // leaked until next call or process exit. allSettled (not all) because
  // a rejected init has already cleaned up its _pendingRelays entry via
  // .finally; we just need to not throw here.
  if (_pendingRelays.size > 0) {
    await Promise.allSettled(Array.from(_pendingRelays.values()));
  }
  // Relays drain CONCURRENTLY. Every server.close() is issued before the
  // first await -- the Promise executor below runs synchronously -- so the
  // DRAIN_TIMEOUT_MS windows overlap and teardown costs ~2s in total rather
  // than 2s per relay. Sequentially that was up to two minutes of exit
  // latency at the 64-relay warn threshold, on a path that runs from the
  // SIGINT handler. It also makes the budget mean what the constant says:
  // sequentially every relay but the first inherited the earlier relays'
  // drain time for free, so the last one could hold a live tunnel well past
  // 2s before being force-closed. Debug lines now appear in completion
  // order rather than insertion order.
  await Promise.all(Array.from(_relays.values(), async (r) => {
    // Report the relay's own `display` field (host:port) -- never anything
    // derived from the key. The key embeds BOTH the username and a password
    // hash (host:port:username:pwhash), and this line used to strip its last
    // segment: that removed the username back when the key had three
    // segments, and removed the HASH -- printing the username -- once the
    // hash was appended. Measured, with --debug and an authenticated socks5
    // upstream: `closed relay for 10.0.0.9:1080:acct-9f3e1`.
    //
    // The local port is what separates two relays on the SAME upstream, which
    // is the whole reason the key carries the password: `display` is identical
    // for both, so without the port this printed N indistinguishable lines.
    // It is also the one field that ties a teardown back to the
    // `127.0.0.1:<port> -> <upstream>` line ensureRelay logged at startup.
    const displayKey = r.display;
    const startedWith = r.activeSockets.size;

    // server.close() stops accepting new connections and resolves only
    // when all existing sockets have closed naturally. Race that against
    // DRAIN_TIMEOUT_MS: if active tunnels finish flushing in time,
    // Chromium / Puppeteer gets the response bytes it was waiting for;
    // beyond that, force-destroy stragglers (the close callback then
    // fires immediately). Trade-off chosen so SIGINT mid-scan doesn't
    // amputate in-flight responses but a hung tunnel can't block exit.
    const closePromise = new Promise((res) => {
      try { r.server.close(() => res()); } catch (_) { res(); }
    });

    let timer;
    const drained = await Promise.race([
      closePromise.then(() => { if (timer) clearTimeout(timer); return true; }),
      new Promise((res) => {
        timer = setTimeout(() => res(false), DRAIN_TIMEOUT_MS);
        // Don't hold the event loop open on a still-pending drain timer
        // when the close-promise won the race.
        if (typeof timer.unref === 'function') timer.unref();
      })
    ]);

    let forcedCount = 0;
    if (!drained) {
      forcedCount = r.activeSockets.size;
      for (const s of r.activeSockets) { try { s.destroy(); } catch (_) {} }
      await closePromise; // resolves now that the last socket has closed
    }

    if (forceDebug) {
      const note = forcedCount > 0
        ? ` (drain timeout — force-closed ${forcedCount}/${startedWith} active socket(s))`
        : (startedWith > 0 ? ` (drained ${startedWith} active socket(s))` : '');
      console.log(formatLogMessage('proxy', `${SOCKS_RELAY_TAG} closed relay for ${displayKey} via 127.0.0.1:${r.port}${note}`));
    }
  }));
  _relays.clear();
}

module.exports = { ensureRelay, getRelayPort, getRelayStats, closeAllRelays, upstreamKey };
