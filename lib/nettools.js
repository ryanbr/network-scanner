/**
 * Network tools module for whois and dig lookups - COMPLETE FIXED VERSION
 * Provides domain analysis capabilities with proper timeout handling, custom whois servers, and retry logic
 */

// execFile (no shell) for whois/dig invocations -- arguments are passed
// directly to the executable as an argv array, so shell metacharacters in
// config-supplied hostnames or server names CANNOT execute commands. The
// prior `exec(string)` approach interpolated tainted values into a shell
// string protected only by double-quoting, which doesn't stop $()/backticks.
// execSync is retained ONLY for the version-probe helpers below, where
// commands are constant string literals with no user-controlled inputs.
const { execFile, execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const { formatLogMessage, messageColors } = require('./colorize');
const ANSI_REGEX = /\x1b\[[0-9;]*m/g;

// Cycling index for whois server rotation
let whoisServerCycleIndex = 0;

// Attempts per whois server when a site doesn't set `whois_max_retries`.
// Single source of truth: the live retryOptions defaulted to 3 while the
// --dry-run report, README, nwss.1 and --help all said 2 -- so an unconfigured
// site quietly made 50% more attempts than documented, and --dry-run reported a
// number the run would not use. 2 is the documented contract, so the code
// follows it and both readers share this constant.
const DEFAULT_WHOIS_MAX_RETRIES = 2;

// Fallback base delay between whois attempts for callers that don't pass one.
// nwss always does (`whois_delay`, default 3000), so this is a library-caller
// default only -- it previously read 8000 in whoisLookupWithRetry's signature,
// 4000 in the handler and 2000 in the JSDoc, none of which were in force.
const DEFAULT_WHOIS_DELAY_MS = 3000;

// Global dig result cache — shared across ALL handler instances and processUrl calls
// Key: `${domain}-${recordType}`, Value: { result, timestamp }
// DNS records don't change based on what terms you're searching for,
// so we cache the raw dig output and let each handler check its own terms against it
const globalDigResultCache = new Map();
// 28 days, persisted to disk between runs. Two things stay pinned for the whole
// window, so clear .digcache when either matters:
//   - A-records: a domain that moves off a matched IP range (e.g. leaves
//     Cloudflare) keeps answering from cache.
//   - NXDOMAIN: it arrives as success:true (a real answer, see the caching
//     comment in createNetToolsHandler), so a domain that is re-registered or
//     restored still reads as dead until the entry expires. Transient failures
//     (timeout/SERVFAIL/REFUSED) are success:false and are NOT cached, so only
//     the definitive "does not exist" answer persists.
const GLOBAL_DIG_CACHE_TTL = 2419200000;
const GLOBAL_DIG_CACHE_MAX = 10000; // headroom so large multi-URL runs don't evict hot entries mid-run (entries are tiny: a domain + short dig output)

// Global whois result cache — shared across ALL handler instances and processUrl calls
// Whois data is per root domain and doesn't change based on search terms
const globalWhoisResultCache = new Map();
const GLOBAL_WHOIS_CACHE_TTL = 129600000; // 36 hours (persisted to disk between runs). Registrar data is very stable and whois servers rate-limit aggressively, so caching long cuts repeat queries.
const GLOBAL_WHOIS_CACHE_MAX = 2000;

// Persistent disk cache file paths
const DIG_CACHE_FILE = path.join(__dirname, '..', '.digcache');
const WHOIS_CACHE_FILE = path.join(__dirname, '..', '.whoiscache');

// User-maintained list of domains to skip dig confirmation on (.dnsignore) —
// e.g. known-dead cloak domains that SERVFAIL/NXDOMAIN every run and just add
// noise (they're already captured/listed and no longer resolve). One domain per
// line; blank lines and `#` comments ignored. A candidate is skipped if it
// equals, OR is a subdomain of, any entry (so `xptidujgjktk.com` also covers
// `www.xptidujgjktk.com`). It skips the DIG — no lookup, no failure count, not
// captured — and the dig only: whois still runs for a listed domain, this being
// a dig gate.
//
// ignoreDomains is the broader and cheaper gate, and the comparison here used to
// read the wrong way round. nwss.js checks it before the nettools handler is even
// built (`matchesIgnoreDomain` at ~4671, ahead of the handler at ~4748), so an
// entry at or above the root being validated costs NO lookup of either kind and
// nothing is captured. Only an entry naming a host BELOW that root still pays the
// root's dig and whois — the gate tests the registrable root and the parent-walk
// goes upward only, so a more specific entry cannot match it — and that capture is
// dropped afterwards instead. Measured on one fixture, lookups counted by shimming
// dig and whois: root in ignoreDomains 0 lookups, exact host in ignoreDomains both,
// listed in .dnsignore whois only, nothing suppressed both.
const DNS_IGNORE_FILE = path.join(__dirname, '..', '.dnsignore');
// Resolved per call, with NWSS_DNSIGNORE_FILE overriding, so a test can point
// the loader at a temp file. scripts/test-dig-resolver.js used to SKIP its
// four .dnsignore checks whenever a real .dnsignore existed — refusing to
// clobber the operator's list, which is right, but that is every production
// clone, i.e. the only place the feature is ever used. Measured: 13 checks in
// a clone without the file, 9 in one with it.
function dnsIgnorePath() {
  return process.env.NWSS_DNSIGNORE_FILE || DNS_IGNORE_FILE;
}
const dnsIgnoreSet = new Set();
// Domains whose dig was skipped by .dnsignore this run, for the end-of-scan
// DNS summary. A SET, not a counter: the handler runs per REQUEST, so a dead
// domain requested forty times is one skipped lookup, not forty.
const digIgnoredDomains = new Set();
function loadDnsIgnore() {
  try {
    const file = dnsIgnorePath();
    if (!fs.existsSync(file)) return 0;
    dnsIgnoreSet.clear();
    for (let line of fs.readFileSync(file, 'utf8').split('\n')) {
      line = line.trim();
      if (!line || line.startsWith('#')) continue;
      dnsIgnoreSet.add(line.toLowerCase());
    }
    return dnsIgnoreSet.size;
  } catch (_) { return 0; }
}
function isDnsIgnored(name) {
  if (dnsIgnoreSet.size === 0 || !name) return false;
  const n = name.toLowerCase();
  if (dnsIgnoreSet.has(n)) return true;
  // Walk the candidate's OWN parent domains rather than scanning every entry:
  // `a.b.example.com` checks `b.example.com`, `example.com`, `com` -- at most
  // one Set lookup per label, whatever the file's size. The old loop was
  // O(entries) per candidate, and --dnsignore-auto appends to .dnsignore on
  // every run, so the scan got slower the longer the list grew. Exactly
  // equivalent: `n.endsWith('.' + e)` is true iff the text after that dot
  // equals `e`, which is what each slice below is.
  let dot = n.indexOf('.');
  while (dot !== -1) {
    if (dnsIgnoreSet.has(n.slice(dot + 1))) return true;
    dot = n.indexOf('.', dot + 1);
  }
  return false;
}

// Domains that failed dig this run with a DEAD signal (SERVFAIL/REFUSED — a
// resolver reached the authoritative NS and got nothing valid), candidates for
// auto-adding to .dnsignore under --dnsignore-auto. NOT timeout (flaky link,
// possibly live). Populated at the deferred failure-accounting point.
const digDeadCandidates = new Set();
// Append newly-seen dead domains to .dnsignore: only entries NOT already covered
// (equals or subdomain-of an existing line — no dupes), each stamped for
// traceability. Updates the in-memory set so the same run can't double-add.
function appendDnsIgnore() {
  const toAdd = [];
  for (const d of digDeadCandidates) {
    if (!isDnsIgnored(d)) { toAdd.push(d); dnsIgnoreSet.add(d.toLowerCase()); }
  }
  if (toAdd.length === 0) return { added: 0, domains: [] };
  try {
    const stamp = new Date().toISOString().slice(0, 10);
    fs.appendFileSync(dnsIgnorePath(), `\n# auto-added ${stamp} (dead: SERVFAIL/REFUSED)\n${toAdd.join('\n')}\n`);
    return { added: toAdd.length, domains: toAdd };
  } catch (e) { return { added: 0, domains: [], error: e.message }; }
}

// Index of hostnames known to resolve, populated as a side effect of
// positive dig/whois cache writes AND cache hits. nwss.js's DNS pre-check
// reads this via domainKnownToResolve() so it can skip its own resolve4
// call on hosts that dig or whois have already proven live within their
// cache TTL window (dig 28d / whois 36h). Populating on cache HITS (not just writes) handles
// the --dns-cache disk-load case where entries arrive without going
// through the in-process write path. Stale entries -- hostname in Set but
// the dig/whois entry has since been evicted -- are harmless: worst case
// is one wasted pre-check next time the hostname comes through.
const knownResolvedHostnames = new Set();
const MAX_RESOLVED_HOSTNAMES = 5000;

function markResolved(hostname) {
  if (!hostname) return;
  if (knownResolvedHostnames.size >= MAX_RESOLVED_HOSTNAMES) {
    // FIFO eviction -- Set iteration order is insertion order.
    knownResolvedHostnames.delete(knownResolvedHostnames.values().next().value);
  }
  knownResolvedHostnames.add(hostname);
}

/**
 * Returns true if dig or whois has produced a verifiable-positive result
 * for this hostname during the current process lifetime. nwss.js's DNS
 * pre-check uses this to skip resolve4 calls on hosts we already know
 * are live. False does NOT mean "unresolvable" -- it means "we have no
 * recent evidence either way; do the pre-check".
 */
function domainKnownToResolve(hostname) {
  return knownResolvedHostnames.has(hostname);
}

// Dig responses with success:true can still represent NXDOMAIN -- the dig
// COMMAND succeeded but the DNS RESPONSE is "no such name". The output
// string is the only reliable signal. NOERROR + non-zero answer count =
// the hostname genuinely resolved.
function digOutputIndicatesResolution(output) {
  if (!output) return false;
  if (!output.includes('status: NOERROR')) return false;
  // ANSWER: 0 means NOERROR but no records of the requested type -- the
  // hostname exists at this label but doesn't have THIS record type.
  // For our purposes (proving the name is live) that's still useful, but
  // strictly "domain has nameservers and returned authoritative empty"
  // is weaker than "domain returned an actual A/AAAA". Conservative
  // choice: require non-zero answer count.
  if (/ANSWER:\s*0\b/.test(output)) return false;
  return true;
}

/**
 * Load persistent cache from disk into in-memory Map
 * Skips expired entries and enforces max size
 * @param {string} filePath - Path to cache file
 * @param {Map} cache - In-memory cache Map to populate
 * @param {number} ttl - TTL in milliseconds
 * @param {number} maxSize - Maximum cache entries
 */
function loadDiskCache(filePath, cache, ttl, maxSize) {
  // Also clean up stray `<name>.<pid>.tmp` files from an interrupted save.
  // The atomic-write path (saveDiskCache below) writes to a per-pid tmp then
  // renames; a process killed mid-write leaves its tmp behind. Only sweep one
  // whose owning pid is GONE: this used to unlink a fixed `${filePath}.tmp`
  // unconditionally, which deleted the file another scanner was writing at
  // that moment -- its write continued to an unlinked inode and the rename
  // then failed ENOENT into a silent catch, so a starting run quietly voided
  // a finishing run's cache save. Same liveness test browserexit.js uses:
  // only ESRCH means the owner is really gone.
  try {
    const dir = path.dirname(filePath);
    const prefix = path.basename(filePath) + '.';
    for (const name of fs.readdirSync(dir)) {
      if (!name.startsWith(prefix) || !name.endsWith('.tmp')) continue;
      const pid = Number(name.slice(prefix.length, -'.tmp'.length));
      if (!Number.isInteger(pid) || pid <= 0) continue;
      let alive = true;
      try { process.kill(pid, 0); } catch (e) { alive = e.code !== 'ESRCH'; }
      if (!alive) { try { fs.unlinkSync(path.join(dir, name)); } catch {} }
    }
  } catch {}

  try {
    if (!fs.existsSync(filePath)) return;
    const data = JSON.parse(fs.readFileSync(filePath, 'utf-8'));
    const now = Date.now();
    let loaded = 0;
    for (const [key, entry] of Object.entries(data)) {
      if (loaded >= maxSize) break;
      if (now - entry.timestamp < ttl) {
        cache.set(key, entry);
        loaded++;
      }
    }
  } catch (err) {
    // Corrupt or unreadable cache file — delete and start fresh.
    // Surface the event so the user knows they lost their warm cache;
    // previously this was a silent reset, which made "why did my dns
    // cache stop helping?" hard to diagnose.
    console.warn(`${messageColors.highlight('[dns-cache]')} ${path.basename(filePath)} was unreadable (${err.message}); starting fresh`);
    try { fs.unlinkSync(filePath); } catch {}
  }
}

/**
 * Save in-memory cache to disk, evicting oldest entries if over max size
 * @param {string} filePath - Path to cache file
 * @param {Map} cache - In-memory cache Map to persist
 * @param {number} ttl - TTL in milliseconds
 * @param {number} maxSize - Maximum cache entries
 */
function saveDiskCache(filePath, cache, ttl, maxSize) {
  try {
    const now = Date.now();
    const entries = {};
    let count = 0;

    // Collect valid entries, skip expired
    for (const [key, entry] of cache) {
      if (now - entry.timestamp < ttl) {
        entries[key] = entry;
        count++;
      }
    }

    // Build the final payload (with trimming if over cap). Compact JSON
    // -- saveDiskCache runs on the synchronous 'exit' handler when
    // --dns-cache is set, so any work here directly delays scan exit.
    // Several times faster than pretty-print on multi-megabyte caches
    // and the file is not intended for human reading.
    let payload;
    if (count > maxSize) {
      const sorted = Object.entries(entries)
        .sort((a, b) => b[1].timestamp - a[1].timestamp)
        .slice(0, maxSize);
      const trimmed = {};
      for (const [key, entry] of sorted) {
        trimmed[key] = entry;
      }
      payload = JSON.stringify(trimmed);
    } else {
      payload = JSON.stringify(entries);
    }

    // Atomic write: writeFileSync to a sibling .tmp path, then rename.
    // If the process is killed mid-write (SIGKILL, OOM, power loss) the
    // .tmp is left as garbage but the real filePath is either complete
    // or absent -- never half-written. loadDiskCache sweeps stray .tmp
    // files on next startup.
    // Matches the pattern already used in lib/adblock-rust.js per the
    // CLAUDE.md convention, INCLUDING the pid suffix. That suffix was
    // omitted here on the reasoning that saveDiskCache only runs from the
    // single 'exit' handler, so there was no concurrent-process race --
    // true of one process, false of two. Two scanners sharing this clone
    // (a scheduled loop plus a second one) each have their own exit
    // handler, and both opened the SAME `.tmp` with O_TRUNC: the rename is
    // atomic but what it renamed was a mixture of two payloads, and
    // loadDiskCache's JSON.parse then throws into a silent catch, dropping
    // the entire cache. Per-pid tmp names make a concurrent save a
    // harmless last-writer-wins instead.
    const tmpPath = filePath + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmpPath, payload);
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Disk write failed -- non-fatal, in-memory cache still works.
    // Best-effort cleanup of any stray tmp file from this attempt so
    // it doesn't accumulate over repeated failures.
    try { fs.unlinkSync(filePath + '.' + process.pid + '.tmp'); } catch {}
  }
}

// Track in-flight lookups to prevent duplicate concurrent requests
const pendingDigLookups = new Map();
const pendingWhoisLookups = new Map();

/**
 * Enforce a hard size cap on the dig/whois global caches. Evicts expired
 * entries first; if the cache is still over cap after that (i.e. every
 * remaining entry is within its TTL but there are simply too many),
 * deletes the oldest entries by timestamp until size <= max. Without the
 * second pass the caches could grow unbounded on scans of many unique
 * hostnames whose entries hadn't expired yet.
 *
 * @param {Map} cache - cache Map to prune
 * @param {number} maxSize - desired hard cap
 * @param {number} ttl - TTL in ms; entries older than this are evicted first
 * @returns {{expired: number, overflow: number}} eviction counts
 */
function enforceCacheCap(cache, maxSize, ttl) {
  if (cache.size <= maxSize) return { expired: 0, overflow: 0 };
  const now = Date.now();
  let expired = 0;
  for (const [key, entry] of cache.entries()) {
    if (now - entry.timestamp > ttl) {
      cache.delete(key);
      expired++;
    }
  }
  let overflow = 0;
  if (cache.size > maxSize) {
    // Snapshot timestamps and sort ascending, evict the oldest few.
    const byAge = Array.from(cache.entries())
      .sort((a, b) => a[1].timestamp - b[1].timestamp);
    const toDrop = cache.size - maxSize;
    for (let i = 0; i < toDrop; i++) {
      cache.delete(byAge[i][0]);
      overflow++;
    }
  }
  return { expired, overflow };
}

// DNS cache statistics. freshDig / freshWhois are sample lists for
// end-of-scan visibility; capped at MAX_FRESH_LIST entries (FIFO) so
// they can't grow unbounded on scans with thousands of unique fresh
// lookups. digMisses/whoisMisses retain the full count, so callers
// who want totals can read those; freshDig/freshWhois are intended as
// "show me which domains" diagnostic samples.
const MAX_FRESH_LIST = 1000;
const dnsCacheStats = { digHits: 0, digMisses: 0, digFailures: 0, whoisHits: 0, whoisMisses: 0, freshDig: [], freshWhois: [], digFailedSamples: [] };

function pushFreshSample(arr, item) {
  if (arr.length >= MAX_FRESH_LIST) arr.shift();
  arr.push(item);
}

/**
 * Get DNS cache statistics for end-of-scan reporting
 * @returns {Object} Cache hit/miss counts and fresh domain lists
 */
function getDnsCacheStats() {
  return { ...dnsCacheStats, digIgnored: digIgnoredDomains.size };
}

// Disk cache is opt-in via --dns-cache flag
let diskCacheEnabled = false;

// Optional dig resolver(s), set from --dns. When non-empty, dig queries
// `@<one of these>` (round-robin) instead of the system resolver — so dig uses
// the same reliable servers as the pre-check rather than a flaky /etc/resolv.conf
// (the cause of `dig: Command timeout` drops on Cloudflare-fronted ad domains).
let digResolvers = [];
let digResolverCursor = 0;
// dig's `@server` wants a bare IP; strip any `ipv4:port` / `[ipv6]:port` form.
// Out-of-range ports are ignored rather than handed to dig: lib/dns.js's
// validation admits any \d{1,5} (so `:0` and `:99999` can reach us), and a bad
// `-p` makes dig fail outright -- worse than querying the default port.
function digSpecPort(raw) {
  if (raw == null) return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}
// Split a --dns spec into what dig needs: the bare address, and any explicit
// port. lib/dns.js accepts `ipv4:port` and `[ipv6]:port` -- the form
// Resolver.setServers() understands -- and the DNS pre-check really does query
// that port. This used to return the address alone, so the two halves of one
// --dns flag talked to DIFFERENT servers: measured with a listener on
// 127.0.0.1:5353 and `--dns 127.0.0.1:5353`, the pre-check sent its queries
// there while dig ran as `dig @127.0.0.1`, i.e. port 53, silently. dig takes
// the port as `-p`.
function digServerFromSpec(spec) {
  const s = String(spec).trim();
  const br = s.match(/^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$/);
  if (br) return { addr: br[1], port: digSpecPort(br[2]) };
  const v4p = s.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
  if (v4p) return { addr: v4p[1], port: digSpecPort(v4p[2]) };
  return { addr: s, port: null };
}
function setDigResolvers(servers) {
  digResolvers = (Array.isArray(servers) ? servers : []).filter(Boolean).map(digServerFromSpec);
}
// Ordered `@server` attempt list for ONE dig lookup: starts at the round-robin
// cursor (advanced once per lookup, preserving the old fairness) then falls
// through the remaining resolvers as failover. Returns [null] when no --dns
// resolvers are configured — a single attempt via the system resolver.
function digServerAttemptList() {
  if (digResolvers.length === 0) return [null];
  const start = digResolverCursor++ % digResolvers.length;
  const list = [];
  for (let i = 0; i < digResolvers.length; i++) {
    list.push(digResolvers[(start + i) % digResolvers.length]);
  }
  return list;
}

// Concurrency cap for the actual `dig` subprocess (counting semaphore, mirrors
// the DNS pre-check's in lib/dns.js). With a high max_concurrent the scanner can
// fire that many simultaneous dig lookups at the same handful of public
// resolvers; the burst gets rate-limited / dropped (and is rough on WSL2's
// UDP-through-NAT path). Capping in-flight digs paces the burst; excess callers
// queue and drain as slots free. Wraps ONLY the network call — cache hits and
// single-flight-deduped lookups return before ever acquiring a slot, so only
// genuine cache-miss lookups contend for it. Configurable via `dig_max_concurrent`
// (default 6); 0 or negative disables the cap.
let digMaxInFlight = 6;
let digInFlight = 0;
const digWaiters = [];
function setDigConcurrency(n) {
  const v = parseInt(n, 10);
  if (Number.isFinite(v)) digMaxInFlight = v; // <= 0 => uncapped (acquire is a no-op)
}
function acquireDigSlot() {
  if (digMaxInFlight <= 0) return Promise.resolve();
  return new Promise(resolve => {
    if (digInFlight < digMaxInFlight) { digInFlight++; resolve(); }
    else digWaiters.push(resolve);
  });
}
function releaseDigSlot() {
  if (digMaxInFlight <= 0) return;
  // Floored: the slot is acquired and released once per ATTEMPT now, so a
  // stray double-release would otherwise push the counter negative and
  // silently raise the effective cap.
  digInFlight = Math.max(0, digInFlight - 1);
  if (digWaiters.length > 0 && digInFlight < digMaxInFlight) {
    digInFlight++;
    digWaiters.shift()();
  }
}

// Opt-in extra dig retries (dig_retry_failed). On a bursty resolver the first
// UDP+TCP pass can fail while a fresh attempt a few seconds later succeeds
// (verified: manual re-dig seconds later resolved a domain that just failed).
// When set, digLookup appends this many extra TCP attempts, each after a longer
// backoff, so a transient burst gets more chances to clear before the lookup
// gives up. Bounded and only reached on total failure; the recovered result
// flows through the normal match path (no end-of-run injection needed). 0 = off.
let digExtraRetries = 0;
function setDigExtraRetries(n) {
  const v = parseInt(n, 10);
  if (Number.isFinite(v) && v >= 0) digExtraRetries = Math.min(v, 5); // cap so a typo can't stall a run
}
// Backoff before each extra retry (dig_retry_backoff). Widen to cover longer
// resolver bursts — a short pause only clears a brief burst; a longer one waits
// out a resolver that stays flaky for tens of seconds. Default 3s, capped 60s.
let digRetryBackoffMs = 3000;
function setDigRetryBackoff(ms) {
  const v = parseInt(ms, 10);
  if (Number.isFinite(v) && v >= 0) digRetryBackoffMs = Math.min(v, 60000);
}

/**
 * Enable persistent disk caching for dig/whois results.
 * Call this when --dns-cache flag is set. Idempotent — repeated calls
 * are no-ops, which prevents double-loading the cache files and double-
 * registering the 'exit' handler that flushes them on shutdown.
 */
function enableDiskCache() {
  if (diskCacheEnabled) return;
  diskCacheEnabled = true;
  loadDiskCache(DIG_CACHE_FILE, globalDigResultCache, GLOBAL_DIG_CACHE_TTL, GLOBAL_DIG_CACHE_MAX);
  loadDiskCache(WHOIS_CACHE_FILE, globalWhoisResultCache, GLOBAL_WHOIS_CACHE_TTL, GLOBAL_WHOIS_CACHE_MAX);

  // Warm knownResolvedHostnames from disk-loaded entries so the very
  // first URL per cached domain also skips the c-ares pre-check (instead
  // of waiting for the cache-hit handler to fire later in the URL's
  // pipeline). Entries written by older versions of this module lack the
  // `hostname` field -- they're skipped here and fall back to lazy
  // on-hit population. Same positive-resolution gates apply as the live
  // write/hit paths (dig: NOERROR + non-zero answers; whois: success).
  let digWarm = 0;
  let whoisWarm = 0;
  for (const entry of globalDigResultCache.values()) {
    if (entry.hostname && entry.result && entry.result.success &&
        digOutputIndicatesResolution(entry.result.output)) {
      markResolved(entry.hostname);
      digWarm++;
    }
  }
  for (const entry of globalWhoisResultCache.values()) {
    if (entry.hostname && entry.result && entry.result.success) {
      markResolved(entry.hostname);
      whoisWarm++;
    }
  }
  // Debug log only if anything was actually warmed; silent on fresh
  // installs / empty disk caches.
  if (digWarm > 0 || whoisWarm > 0) {
    console.log(`${messageColors.highlight('[dns-cache]')} Warmed resolved-hostnames index from disk: ${digWarm} dig + ${whoisWarm} whois entries`);
  }

  // Save caches to disk once on process exit instead of per-lookup. The
  // 'exit' handler fires synchronously regardless of how the process exits
  // (normal completion, signal, uncaught exception), so a separate signal
  // handler is redundant. We deliberately do NOT install SIGINT/SIGTERM
  // handlers here — nwss.js installs its own async ones that perform
  // browser/VPN cleanup, and a sync handler here would call process.exit(0)
  // first and skip that cleanup entirely.
  const flushCaches = () => {
    saveDiskCache(DIG_CACHE_FILE, globalDigResultCache, GLOBAL_DIG_CACHE_TTL, GLOBAL_DIG_CACHE_MAX);
    saveDiskCache(WHOIS_CACHE_FILE, globalWhoisResultCache, GLOBAL_WHOIS_CACHE_TTL, GLOBAL_WHOIS_CACHE_MAX);
  };
  process.on('exit', flushCaches);
}

/**
 * Strips ANSI color codes from a string for clean file logging
 * @param {string} text - Text that may contain ANSI codes
 * @returns {string} Text with ANSI codes removed
 */
function stripAnsiColors(text) {
  // Remove ANSI escape sequences (color codes)
  ANSI_REGEX.lastIndex = 0;
  return text.replace(ANSI_REGEX, '');
}

/**
 * Validates if whois command is available on the system
 * @returns {Object} Object with isAvailable boolean and version/error info
 */
function validateWhoisAvailability() {
  if (validateWhoisAvailability._cached) return validateWhoisAvailability._cached;
  try {
    const result = execSync('whois --version 2>&1', { encoding: 'utf8' });
    validateWhoisAvailability._cached = {
      isAvailable: true,
      version: result.trim()
    };
  } catch (error) {
    try {
      // `which` is Unix-only; Windows uses `where`. Without this, an installed
      // whois.exe whose `whois --version` errors (e.g. Sysinternals whois)
      // would be false-negatived as unavailable on native Windows.
      execSync(process.platform === 'win32' ? 'where whois' : 'which whois', { encoding: 'utf8' });
      validateWhoisAvailability._cached = {
        isAvailable: true,
        version: 'whois (version unknown)'
      };
    } catch (e) {
      validateWhoisAvailability._cached = {
        isAvailable: false,
        error: 'whois command not found'
      };
    }
  }
  return validateWhoisAvailability._cached;
}

/**
 * Validates if dig command is available on the system
 * @returns {Object} Object with isAvailable boolean and version/error info
 */
function validateDigAvailability() {
  if (validateDigAvailability._cached) return validateDigAvailability._cached;
  try {
    const result = execSync('dig -v 2>&1', { encoding: 'utf8' });
    validateDigAvailability._cached = {
      isAvailable: true,
      version: result.split('\n')[0].trim()
    };
  } catch (error) {
    validateDigAvailability._cached = {
      isAvailable: false,
      error: 'dig command not found'
    };
  }
  return validateDigAvailability._cached;
}

/**
 * Spawn a process with execFile (no shell) and a hard timeout. Arguments
 * are passed directly as argv -- shell metacharacters in any element
 * cannot execute commands. Replaces the prior exec(string)-based helper
 * whose double-quote-only protection failed against $()/backticks.
 *
 * @param {string} cmd - Executable name or path
 * @param {string[]} args - Argument vector (each element a separate arg)
 * @param {number} timeout - Timeout in milliseconds
 * @returns {Promise<{stdout:string, stderr:string}>} -- rejects on timeout/error
 */
function execFileWithTimeout(cmd, args, timeout = 10000) {
  return new Promise((resolve, reject) => {
    // Hoisted before the callbacks that reference it. Previously `const
    // timer = setTimeout(...)` was declared after the exec callback /
    // 'error' listener that both did `if (timer) clearTimeout(timer)` —
    // worked in practice because exec defers callbacks via nextTick, but
    // structurally fragile (a synchronous exec failure would TDZ-throw).
    let timer = null;

    const child = execFile(cmd, args, { encoding: 'utf8' }, (error, stdout, stderr) => {
      if (timer) clearTimeout(timer);

      if (error) {
        reject(error);
      } else {
        resolve({ stdout, stderr });
      }
    });

    timer = setTimeout(() => {
      child.kill('SIGTERM');

      // Force kill after 2 seconds if SIGTERM doesn't work. unref() so this
      // tail timer doesn't keep the event loop alive past scan completion —
      // a dig that times out near the end of a scan would otherwise delay
      // exit by ~2 seconds.
      const killTimer = setTimeout(() => {
        if (!child.killed) {
          child.kill('SIGKILL');
        }
      }, 2000);
      killTimer.unref();

      reject(new Error(`Command timeout after ${timeout}ms: ${cmd} ${args.join(' ')}`));
    }, timeout);
    // unref the outer timeout too — a hung dig/whois firing AFTER the
    // per-URL drain (3s cap) already returned would otherwise hold the
    // event loop alive for up to `timeout` (5-10s) on scan exit. The exec
    // callback / 'error' handler still clear it via the existing
    // clearTimeout, so this only matters for the genuinely-hung case.
    if (typeof timer.unref === 'function') timer.unref();

    // Handle child process errors
    child.on('error', (err) => {
      if (timer) clearTimeout(timer);
      reject(err);
    });
  });
}

/**
 * Selects a whois server from the configuration
 * @param {string|Array<string>} whoisServer - Single server string or array of servers
 * @param {string} mode - Selection mode: 'random' (default) or 'cycle'
 * @returns {string|null} Selected whois server or null if none specified
 */
function selectWhoisServer(whoisServer = '', mode = 'random'){
  if (!whoisServer) {
    return null; // Use default whois behavior
  }
  
  if (typeof whoisServer === 'string') {
    return whoisServer;
  }
  
  if (Array.isArray(whoisServer) && whoisServer.length > 0) {
    if (mode === 'cycle') {
      const selectedServer = whoisServer[whoisServerCycleIndex % whoisServer.length];
      whoisServerCycleIndex = (whoisServerCycleIndex + 1) % whoisServer.length;
      
      return selectedServer;
    } else {
      // Random selection (default behavior)
      const randomIndex = Math.floor(Math.random() * whoisServer.length);
      return whoisServer[randomIndex];
    }
  }
  
  return null;
}

/**
 * Gets common whois servers for debugging/fallback suggestions
 * @returns {Array<string>} List of common whois servers
 */
function getCommonWhoisServers() {
  return [
    'whois.iana.org',
    'whois.internic.net', 
    'whois.verisign-grs.com',
    'whois.markmonitor.com',
    'whois.godaddy.com',
    'whois.namecheap.com',
    'whois.1and1.com'
  ];
}

/**
 * Suggests alternative whois servers based on domain TLD
 * @param {string} domain - Domain to get suggestions for
 * @param {string} failedServer - Server that failed (to exclude from suggestions)
 * @returns {Array<string>} Suggested whois servers
 */
function suggestWhoisServers(domain, failedServer = null) {
  const tld = domain.split('.').pop().toLowerCase();
  const suggestions = [];
  
  // TLD-specific servers
  const tldServers = {
    'com': ['whois.verisign-grs.com', 'whois.internic.net'],
    'net': ['whois.verisign-grs.com', 'whois.internic.net'],
    'org': ['whois.pir.org'],
    'info': ['whois.afilias.net'],
    'biz': ['whois.neulevel.biz'],
    'uk': ['whois.nominet.uk'],
    'de': ['whois.denic.de'],
    'fr': ['whois.afnic.fr'],
    'it': ['whois.nic.it'],
    'nl': ['whois.domain-registry.nl']
  };
  
  if (tldServers[tld]) {
    suggestions.push(...tldServers[tld]);
  }
  
  // Add common servers
  suggestions.push(...getCommonWhoisServers());
  
  // Remove duplicates and failed server
  const uniqueSuggestions = [...new Set(suggestions)];
  return failedServer ? uniqueSuggestions.filter(s => s !== failedServer) : uniqueSuggestions;
}

/**
 * Performs a whois lookup on a domain with proper timeout handling and custom server support (basic version)
 * @param {string} domain - Domain to lookup
 * @param {number} timeout - Timeout in milliseconds (default: 10000)
 * @param {string|Array<string>} whoisServer - Custom whois server(s) to use
 * @param {boolean} debugMode - Enable debug logging (default: false)
 * @returns {Promise<Object>} Object with success status and output/error
 */
async function whoisLookup(domain = '', timeout = 10000, whoisServer = '', debugMode = false, logFunc = null) {
  const startTime = Date.now();
  let cleanDomain, selectedServer, whoisCommand;
  
  try {
    // Clean domain (remove protocol, path, etc)
    cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');

    // Select whois server if provided
    selectedServer = selectWhoisServer(whoisServer);

    // Build whois argv. Pass each token as a separate argv element --
    // execFile does NOT spawn a shell, so neither cleanDomain nor
    // selectedServer can inject commands no matter what they contain.
    // The leading `--` is preserved so dashes in `cleanDomain` don't get
    // re-interpreted as flags by the whois binary itself.
    let whoisArgs;
    if (selectedServer) {
      whoisArgs = ['-h', selectedServer, '--', cleanDomain];
    } else {
      whoisArgs = ['--', cleanDomain];
    }
    // Kept as a display string for debug logging only -- never executed.
    whoisCommand = `whois ${whoisArgs.join(' ')}`;

    if (debugMode) {
      if (logFunc) {
        logFunc(`${messageColors.highlight('[whois]')} Starting lookup for ${cleanDomain} (timeout: ${timeout}ms)`);
        logFunc(`${messageColors.highlight('[whois]')} Command: ${whoisCommand}`);
      } else {
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Starting lookup for ${cleanDomain} (timeout: ${timeout}ms)`));
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Command: ${whoisCommand}`));
      }
    }

    const { stdout, stderr } = await execFileWithTimeout('whois', whoisArgs, timeout);
    const duration = Date.now() - startTime;

    // Treat stderr as failure ONLY when there's no usable stdout. Many whois
    // servers/clients emit non-fatal notices to stderr — referral/redirect
    // lines, rate-limit and GDPR "data redacted" banners, registry
    // disclaimers — while returning the real record on stdout. The old "any
    // stderr -> fail" path discarded those valid records (and triggered
    // needless fallback retries in whoisLookupWithRetry). When stdout has
    // content we prefer it and treat the lookup as successful; the downstream
    // term match is the real gate, so this can't manufacture a match. stderr
    // is still surfaced in debug logging below for visibility.
    const hasUsableStdout = !!(stdout && stdout.trim());

    if (!hasUsableStdout && stderr && stderr.trim()) {
      if (debugMode) {
        if (logFunc) {
          logFunc(`${messageColors.highlight('[whois]')} Lookup failed for ${cleanDomain} after ${duration}ms`);
          logFunc(`${messageColors.highlight('[whois]')} Server: ${selectedServer || 'default'}`);
          logFunc(`${messageColors.highlight('[whois]')} Error: ${stderr.trim()}`);
          logFunc(`${messageColors.highlight('[whois]')} Command executed: ${whoisCommand}`);
        } else {
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Lookup failed for ${cleanDomain} after ${duration}ms`));
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Server: ${selectedServer || 'default'}`));
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Error: ${stderr.trim()}`));
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Command executed: ${whoisCommand}`));
        }
      if (selectedServer) {
          if (logFunc) {
            logFunc(`${messageColors.highlight('[whois]')} Custom server used: ${selectedServer}`);
          } else {
            console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Custom server used: ${selectedServer}`));
          }
        }
      }
      
      return {
        success: false,
        error: stderr.trim(),
        domain: cleanDomain,
        whoisServer: selectedServer,
        duration: duration,
        command: whoisCommand
      };
    }
    
    if (debugMode) {
      if (logFunc) {
        logFunc(`${messageColors.highlight('[whois]')} Lookup successful for ${cleanDomain} after ${duration}ms`);
        logFunc(`${messageColors.highlight('[whois]')} Server: ${selectedServer || 'default'}`);
        logFunc(`${messageColors.highlight('[whois]')} Output length: ${stdout.length} characters`);
      } else {
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Lookup successful for ${cleanDomain} after ${duration}ms`));
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Server: ${selectedServer || 'default'}`));
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Output length: ${stdout.length} characters`));
      }
      // Non-fatal stderr alongside usable stdout — kept visible so a real
      // problem (truncation, partial referral) is still diagnosable even
      // though we're treating the lookup as a success.
      if (stderr && stderr.trim()) {
        const note = `${messageColors.highlight('[whois]')} Non-fatal stderr (stdout used): ${stderr.trim()}`;
        if (logFunc) logFunc(note);
        else console.log(formatLogMessage('debug', note));
      }
    }
    
    return {
      success: true,
      output: stdout,
      domain: cleanDomain,
      whoisServer: selectedServer,
      duration: duration,
      command: whoisCommand
    };
  } catch (error) {
    const duration = Date.now() - startTime;
    const isTimeout = error.message.includes('timeout') || error.message.includes('Command timeout');
    const errorType = isTimeout ? 'timeout' : 'error';
    
    if (debugMode) {
      if (logFunc) {
        logFunc(`${messageColors.highlight('[whois]')} Lookup ${errorType} for ${cleanDomain || domain} after ${duration}ms`);
        logFunc(`${messageColors.highlight('[whois]')} Server: ${selectedServer || 'default'}`);
        logFunc(`${messageColors.highlight('[whois]')} Command: ${whoisCommand || 'command not built'}`);
        logFunc(`${messageColors.highlight('[whois]')} ${errorType === 'timeout' ? 'Timeout' : 'Error'}: ${error.message}`);
      } else {
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Lookup ${errorType} for ${cleanDomain || domain} after ${duration}ms`));
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Server: ${selectedServer || 'default'}`));
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Command: ${whoisCommand || 'command not built'}`));
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} ${errorType === 'timeout' ? 'Timeout' : 'Error'}: ${error.message}`));
      }
      
       if (selectedServer) {
        if (logFunc) {
          logFunc(`${messageColors.highlight('[whois]')} Failed server: ${selectedServer} (custom)`);
        } else {
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Failed server: ${selectedServer} (custom)`));
        }
      } else {
        if (logFunc) {
          logFunc(`${messageColors.highlight('[whois]')} Failed server: system default whois server`);
        } else {
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Failed server: system default whois server`));
        }
      }
      
      if (isTimeout) {
        if (logFunc) {
          logFunc(`${messageColors.highlight('[whois]')} Timeout exceeded ${timeout}ms limit`);
        } else {
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Timeout exceeded ${timeout}ms limit`));
        }
        if (selectedServer) {
          if (logFunc) {
            logFunc(`${messageColors.highlight('[whois]')} Consider using a different whois server or increasing timeout`);
          } else {
            console.log(formatLogMessage('debug', `${messageColors.highlight('[whois]')} Consider using a different whois server or increasing timeout`));
          }
        }
      }
    }
    
    return {
      success: false,
      error: error.message,
      domain: cleanDomain || domain,
      whoisServer: selectedServer,
      duration: duration,
      command: whoisCommand,
      isTimeout: isTimeout,
      errorType: errorType
    };
  }
}

/**
 * Performs a whois lookup with retry logic and fallback servers
 * @param {string} domain - Domain to lookup
 * @param {number} timeout - Timeout in milliseconds (default: 10000)
 * @param {string|Array<string>} whoisServer - Custom whois server(s) to use
 * @param {boolean} debugMode - Enable debug logging (default: false)
 * @param {Object} retryOptions - Retry configuration options
 * @param {number} whoisDelay - Base delay in ms between whois attempts; it is
 *   multiplied into a progressive backoff (see the loop below) rather than being
 *   a flat per-request pause (default: 3000, matching nwss's `whois_delay`)
 * @returns {Promise<Object>} Object with success status and output/error
 */
async function whoisLookupWithRetry(domain = '', timeout = 10000, whoisServer = '', debugMode = false, retryOptions = {}, whoisDelay = DEFAULT_WHOIS_DELAY_MS, logFunc = null) {
  const {
    maxRetries = 3,
    timeoutMultiplier = 1.5,
    useFallbackServers = true,
    retryOnTimeout = true,
    retryOnError = true
  } = retryOptions;

  let serversToTry = [];
  
  // Build list of servers to try
  if (whoisServer && whoisServer !== '') {
    if (Array.isArray(whoisServer)) {
      serversToTry = [...whoisServer]; // Copy array to avoid modifying original
    } else {
      serversToTry = [whoisServer];
    }
  } else {
    serversToTry = ['']; // Default server (empty string instead of null)
  }
  
  // Add fallback servers if enabled and we have custom servers
  if (useFallbackServers && whoisServer && whoisServer !== '') {
    const fallbacks = suggestWhoisServers(domain).slice(0, 3);
    // Only add fallbacks that aren't already in our list
    const existingServers = serversToTry.filter(s => s !== '');
        const existingServerCount = existingServers.length;
        const newFallbacks = fallbacks.filter(fb => {
          for (let i = 0; i < existingServerCount; i++) {
            if (existingServers[i] === fb) return false;
          }
          return true;
        });
    serversToTry.push(...newFallbacks);
  }
  
  let lastError = null;
  let totalAttempts = 0;
  let serversAttempted = [];
  
  if (debugMode) {
      const totalServers = serversToTry.length;
    if (logFunc) {
        logFunc(`${messageColors.highlight('[whois-retry]')} Starting whois lookup for ${domain} with ${totalServers} server(s) to try`);
      logFunc(`${messageColors.highlight('[whois-retry]')} Servers: [${serversToTry.map(s => s || 'default').join(', ')}]`);
      logFunc(`${messageColors.highlight('[whois-retry]')} Retry settings: maxRetries=${maxRetries} per server, timeoutMultiplier=${timeoutMultiplier}, retryOnTimeout=${retryOnTimeout}, retryOnError=${retryOnError}`);
    } else {
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Starting whois lookup for ${domain} with ${totalServers} server(s) to try`));
      console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Servers: [${serversToTry.map(s => s || 'default').join(', ')}]`));
      console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Retry settings: maxRetries=${maxRetries} per server, timeoutMultiplier=${timeoutMultiplier}, retryOnTimeout=${retryOnTimeout}, retryOnError=${retryOnError}`));
    }
  }
  
  // Try each server with retry logic
  const serverCount = serversToTry.length;
  for (let serverIndex = 0; serverIndex < serverCount; serverIndex++) {
    const server = serversToTry[serverIndex];
    let currentTimeout = timeout;
    let retryCount = 0;
    serversAttempted.push(server);
    
    if (debugMode) {
      const serverName = (server && server !== '') ? server : 'default';
      if (logFunc) {
        logFunc(`${messageColors.highlight('[whois-retry]')} Server ${serverIndex + 1}/${serverCount}: ${serverName} (max ${maxRetries} attempts)`);
      } else {
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Server ${serverIndex + 1}/${serverCount}: ${serverName} (max ${maxRetries} attempts)`));
      }
    }
    
    // Retry this server up to maxRetries times
    while (retryCount < maxRetries) {
      totalAttempts++;
      const attemptNum = retryCount + 1;
      
      if (debugMode) {
        const serverName = (server && server !== '') ? server : 'default';
        if (logFunc) {
          logFunc(`${messageColors.highlight('[whois-retry]')} Attempt ${attemptNum}/${maxRetries} on server ${serverName} (timeout: ${currentTimeout}ms)`);
        } else {
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Attempt ${attemptNum}/${maxRetries} on server ${serverName} (timeout: ${currentTimeout}ms)`));
        }
      }
      
      // Add progressive delay between retries (but not before first attempt on any server)
      if (retryCount > 0 && whoisDelay > 0) {
        // Progressive delay: base delay * retry attempt number + extra delay.
        // Worked through at the real default whois_delay of 3000 (the old
        // example used 8000, which nwss never passes):
        //   Attempt 2: 3000*1 + 4000 =  7000ms
        //   Attempt 3: 3000*2 + 6000 = 12000ms
        //   Attempt 4+: 3000*3 + 6000 = 15000ms (only if whois_max_retries > 3)
        const delayMultiplier = Math.min(retryCount, 3);
        const baseDelay = whoisDelay * delayMultiplier;
        
        // Add extra delay based on retry attempt
        let extraDelay = 0;
        if (retryCount === 1) {
          extraDelay = 4000; // Extra 4 seconds for 2nd attempt
        } else if (retryCount >= 2) {
          extraDelay = 6000; // Extra 6 seconds for 3rd+ attempts
        }
        
        const actualDelay = baseDelay + extraDelay;
        
        if (debugMode) {
          if (logFunc) {
            logFunc(`${messageColors.highlight('[whois-retry]')} Adding ${actualDelay}ms progressive delay before retry ${retryCount + 1} (base: ${baseDelay}ms + extra: ${extraDelay}ms)...`);
          } else {
            console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Adding ${actualDelay}ms progressive delay before retry ${retryCount + 1} (base: ${baseDelay}ms + extra: ${extraDelay}ms)...`));
          }
        }
        // unref the retry-delay timer so a pending backoff (up to ~30s on
        // late attempts) can't hold the event loop alive past scan exit
        // when the per-URL drain has already returned. If the process is
        // still otherwise busy, the timer fires normally; if it's the only
        // thing left, the process exits and the now-pointless retry result
        // never lands. Same pattern as the execFile/overall timers
        // unref'd in 83209d4.
        await new Promise(resolve => {
          const t = setTimeout(resolve, actualDelay);
          if (typeof t.unref === 'function') t.unref();
        });
      } else if (serverIndex > 0 && retryCount === 0 && whoisDelay > 0) {
        // Add delay before trying a new server (but not the very first server)
        if (debugMode) {
          if (logFunc) {
            logFunc(`${messageColors.highlight('[whois-retry]')} Adding ${whoisDelay}ms delay before trying new server...`);
          } else {
            console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Adding ${whoisDelay}ms delay before trying new server...`));
          }
        }
        // Same unref rationale as the retry-delay timer above.
        await new Promise(resolve => {
          const t = setTimeout(resolve, whoisDelay);
          if (typeof t.unref === 'function') t.unref();
        });
      } else if (debugMode && whoisDelay === 0) {
        // Log when delay is skipped due to whoisDelay being 0
        if (logFunc) {
          logFunc(`${messageColors.highlight('[whois-retry]')} Skipping delay (whoisDelay: ${whoisDelay}ms)`);
        } else {
          console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Skipping delay (whoisDelay: ${whoisDelay}ms)`));
        }
      }
      
      try {
        const result = await whoisLookup(domain, currentTimeout, server || '', debugMode, logFunc);
        
        if (result.success) {
          if (debugMode) {
            if (logFunc) {
              logFunc(`${messageColors.highlight('[whois-retry]')} SUCCESS on attempt ${attemptNum}/${maxRetries} for server ${result.whoisServer || 'default'} (total attempts: ${totalAttempts})`);
            } else {
              console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} SUCCESS on attempt ${attemptNum}/${maxRetries} for server ${result.whoisServer || 'default'} (total attempts: ${totalAttempts})`));
            }
          }
          
          // Add retry info to result
          // V8 Optimized: Object.assign performs better than spread
          return Object.assign({}, result, {
            retryInfo: {
              totalAttempts: totalAttempts,
              maxAttempts: serverCount * maxRetries,
              serversAttempted: serversAttempted,
              finalServer: result.whoisServer,
              retriedAfterFailure: totalAttempts > 1,
              serverRetries: retryCount,
              serverIndex: serverIndex
            }
          });
        }
        
        // Determine if we should retry based on error type
        const shouldRetry = (result.isTimeout && retryOnTimeout) || (!result.isTimeout && retryOnError);
        
        if (debugMode) {
          const serverName = (result.whoisServer && result.whoisServer !== '') ? result.whoisServer : 'default';
          const errorType = result.isTimeout ? 'TIMEOUT' : 'ERROR';
          if (logFunc) {
            logFunc(`${messageColors.highlight('[whois-retry]')} ${errorType} on attempt ${attemptNum}/${maxRetries} with server ${serverName}: ${result.error}`);
          } else {
            console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} ${errorType} on attempt ${attemptNum}/${maxRetries} with server ${serverName}: ${result.error}`));
          }
          
          if (retryCount < maxRetries - 1) {
            if (shouldRetry) {
              if (logFunc) {
                logFunc(`${messageColors.highlight('[whois-retry]')} Will retry attempt ${attemptNum + 1}/${maxRetries} on same server...`);
              } else {
                console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Will retry attempt ${attemptNum + 1}/${maxRetries} on same server...`));
              }
            } else {
              if (logFunc) {
                logFunc(`${messageColors.highlight('[whois-retry]')} Skipping retry on same server (retryOn${result.isTimeout ? 'Timeout' : 'Error'}=${shouldRetry})`);
              } else {
                console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Skipping retry on same server (retryOn${result.isTimeout ? 'Timeout' : 'Error'}=${shouldRetry})`));
              }
            }
          } else if (serverIndex < serverCount - 1) {
            if (logFunc) {
              logFunc(`${messageColors.highlight('[whois-retry]')} Max retries reached for server${serverIndex < serverCount - 1 ? ', will try next server...' : ', no more servers to try'}`);
            } else {
              console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Max retries reached for server${serverIndex < serverCount - 1 ? ', will try next server...' : ', no more servers to try'}`));            }
          }
        }
        
        lastError = result;
        
        // If this is the last retry for this server or we shouldn't retry this error type, break to next server
        if (retryCount >= maxRetries - 1 || !shouldRetry) {
          break;
        }
        
        // Increase timeout for next retry attempt on same server
        retryCount++;
        currentTimeout = Math.round(currentTimeout * timeoutMultiplier);
        
      } catch (error) {
        // Unreachable in practice, and kept as a one-liner rather than deleted:
        // whoisLookup's body is a single try/catch whose try is its first
        // statement and whose catch runs to the end, with every return inside, so
        // it always resolves with a result object -- a bare `try` is also a syntax
        // error. What used to be here was a 30-line duplicate of the retry ladder
        // above (its own lastError shape, its own isRetryableException check on
        // timeout/ECONNRESET/ENOTFOUND) that could never run and could drift from
        // the real decision made from result.isTimeout. If a refactor ever does
        // make whoisLookup throw, this records it and moves to the next server.
        lastError = { success: false, error: error.message, domain, whoisServer: server || '', isTimeout: error.message.includes('timeout'), duration: 0 };
        break;
        }
    }
  }
  
  // All attempts failed
  if (debugMode) {
    const attemptedServerCount = serversAttempted.length;
    if (logFunc) {
      logFunc(`${messageColors.highlight('[whois-retry]')} FINAL FAILURE: All ${totalAttempts} attempts failed for ${domain} across ${attemptedServerCount} server(s)`);
    } else {
      console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} FINAL FAILURE: All ${totalAttempts} attempts failed for ${domain} across ${attemptedServerCount} server(s)`));
    }
    if (lastError) {
      if (logFunc) {
        logFunc(`${messageColors.highlight('[whois-retry]')} Last error: ${lastError.error} (${lastError.isTimeout ? 'timeout' : 'error'})`);
      } else {
        console.log(formatLogMessage('debug', `${messageColors.highlight('[whois-retry]')} Last error: ${lastError.error} (${lastError.isTimeout ? 'timeout' : 'error'})`));
      }
    }
  }
  
  // Return the last error with retry info
  // V8 Optimized: Object.assign instead of spread operator
  return Object.assign({}, lastError, {
    retryInfo: {
      totalAttempts: totalAttempts,
      maxAttempts: serverCount * maxRetries,
      serversAttempted: serversAttempted,
      finalServer: lastError?.whoisServer || '',
      retriedAfterFailure: totalAttempts > 1,
      allAttemptsFailed: true
    }
  });
}

/**
 * Performs a dig lookup on a domain with proper timeout handling
 * @param {string} domain - Domain to lookup
 * @param {string} recordType - DNS record type (A, AAAA, MX, TXT, etc.) default: 'A'
 * @param {number} timeout - Timeout in milliseconds (default: 5000)
 * @returns {Promise<Object>} Object with success status and output/error
 */
async function digLookup(domain = '', recordType = 'A', timeout = 5000) {
  // Clean domain (defensive — callers usually pass an already-clean digDomain).
  const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:\d+$/, '');

  // dig argv-injection guard. dig parses @/-/+ -leading tokens as options
  // (`@host` redirects the query to an arbitrary server, `-f path` reads a
  // file as a query batch) and has no `--` end-of-options marker like whois.
  // Reject anything not hostname-shaped before shelling out — success:false so
  // it's treated as no-match and not cached. (Charset blocks @ + / space etc;
  // the leading-`-` check blocks `-f` and friends, since `-` is valid mid-host.)
  if (!cleanDomain || /[^a-zA-Z0-9._-]/.test(cleanDomain) || cleanDomain.startsWith('-')) {
    return { success: false, error: `invalid domain shape: ${cleanDomain}`, domain: cleanDomain, recordType };
  }

  // Resolver failover: try the round-robin resolver first, then fall through
  // the remaining --dns resolvers on timeout / no-reply / REFUSED / SERVFAIL —
  // the same resilience the whois path already has via whoisLookupWithRetry,
  // and the DNS pre-check has via its rotation. Capped at 3 attempts (matches
  // whois maxRetries default) so a host that's dead on every resolver can't
  // burn the whole nettools budget.
  const attempts = digServerAttemptList();
  const usingResolvers = attempts[0] !== null;

  // Attempt plan — each entry is { server, tcp }. UDP is tried first (fast on a
  // healthy link); a TCP fallback is appended LAST because TCP survives WSL2's
  // UDP-through-NAT packet drops. That drop is the `;; communications error ...
  // timed out` then a bare retry succeeds pattern: the UDP datagram vanishes
  // silently in the NAT layer, but a TCP connection retransmits and gets through.
  // Without the fallback the whole lookup fails (and success:false is NOT cached,
  // so the domain silently drops out of dig/dig-or matching for that run).
  const attemptPlan = [];
  if (usingResolvers) {
    // Pinned --dns resolvers: JS-owned UDP failover across up to 3 (each fast:
    // +time=2 +tries=1), then one TCP retry on the primary resolver.
    const n = Math.min(3, attempts.length);
    for (let i = 0; i < n; i++) attemptPlan.push({ server: attempts[i], tcp: false });
    attemptPlan.push({ server: attempts[0], tcp: true });
  } else {
    // System resolver: bare `dig name type` first (keeps dig's native
    // resolv.conf rotation + UDP retries), then a TCP fallback if that whole
    // burst was dropped.
    attemptPlan.push({ server: null, tcp: false });
    attemptPlan.push({ server: null, tcp: true });
  }
  // Opt-in extra retries (dig_retry_failed): more TCP attempts with a longer
  // backoff, so a bursty resolver gets extra chances to clear before we give up.
  for (let r = 0; r < digExtraRetries; r++) {
    attemptPlan.push({ server: usingResolvers ? attempts[0] : null, tcp: true, backoffMs: digRetryBackoffMs });
  }

  let lastError = 'no resolver attempts made';
  // Track the strongest failure signal seen across attempts so the caller can
  // tell a DEAD domain (SERVFAIL — a resolver reached the authoritative NS and
  // got a broken/no answer) from a FLAKY LINK (timeout — never got a reply) or
  // rate-limiting (REFUSED). SERVFAIL outranks REFUSED outranks timeout.
  let sawServfail = false, sawRefused = false;

  for (let i = 0; i < attemptPlan.length; i++) {
    const { server: digServerArg, tcp, backoffMs } = attemptPlan[i];
    // Build argv (execFile, no shell => args can't be injected):
    //   - system UDP: bare `name type`               (native retries preserved)
    //   - pinned UDP: `@srv +time=2 +tries=1 name type` (JS loop owns failover)
    //   - any TCP:    `[@srv] +tcp +time=3 +tries=2 name type` (WSL2-reliable)
    const digArgs = [];
    // A spec that carried a port adds `-p <port>`, so a resolver on a
    // non-standard port (dnsmasq/unbound on 5353) is queried where the DNS
    // pre-check queries it, not on 53.
    if (digServerArg) {
      digArgs.push('@' + digServerArg.addr);
      if (digServerArg.port) digArgs.push('-p', String(digServerArg.port));
    }
    if (tcp) digArgs.push('+tcp', '+time=3', '+tries=2');
    else if (digServerArg) digArgs.push('+time=2', '+tries=1');
    digArgs.push(cleanDomain, recordType);
    // TCP is slower — allow up to 8s; pinned UDP keeps its 4s ceiling; system
    // bare UDP keeps the full budget for dig's native retries.
    const perAttemptTimeout = tcp ? Math.min(Math.max(timeout, 6000), 8000)
      : usingResolvers ? Math.min(timeout, 4000)
      : timeout;
    const resolverLabel = (digServerArg
      ? digServerArg.addr + (digServerArg.port ? ':' + digServerArg.port : '')
      : 'system resolver') + (tcp ? '+tcp' : '');

    // Back off before a retry so a transient burst (both UDP and TCP time out
    // for a few seconds, then recover) has time to clear — only on the
    // already-failing path, never on a healthy lookup. The standard TCP fallback
    // uses a short 400ms pause; opt-in extra retries carry a longer backoffMs.
    const pauseMs = backoffMs != null ? backoffMs : (tcp && i > 0 ? 400 : 0);
    if (pauseMs > 0) await new Promise(r => setTimeout(r, pauseMs));

    // Cap concurrent dig SUBPROCESSES: acquired per attempt, immediately around
    // the exec, and released in finally so every exit path (return, continue,
    // throw) frees it. Deliberately NOT held across the backoff above — no
    // subprocess is running then, and holding it there let one failing lookup
    // block others for the whole pause (up to dig_retry_backoff, 60s max, times
    // the retry count). Only genuine cache-miss lookups get here at all; cache
    // hits and single-flight-deduped callers never acquire a slot.
    await acquireDigSlot();
    try {
      const { stdout: fullOutput } = await execFileWithTimeout('dig', digArgs, perAttemptTimeout);

      // Judge success by RCODE, not by stderr. dig exits 0 for ANY server
      // response, so non-zero exit (timeout / no-reply) already rejected above.
      // REFUSED/SERVFAIL are resolver-SIDE failures another resolver may not
      // share — fail over instead of accepting an answerless response (the
      // EREFUSED-storm case). NOERROR/NXDOMAIN are definitive => accept.
      const statusMatch = fullOutput.match(/status:\s*([A-Z]+)/i);
      const rcode = statusMatch ? statusMatch[1].toUpperCase() : 'NOERROR';
      if (rcode === 'REFUSED' || rcode === 'SERVFAIL') {
        if (rcode === 'SERVFAIL') sawServfail = true; else sawRefused = true;
        lastError = `dig ${rcode} from ${resolverLabel}`;
        continue; // try next resolver in the failover list
      }

      // Non-empty stderr is intentionally NOT treated as failure here: dig
      // prints `;; communications error ... timed out` warnings to stderr while
      // still returning a valid ANSWER SECTION and exit 0. The old code failed
      // the whole lookup on any stderr, discarding good answers — the exact
      // missed-match pattern under flaky resolvers.
      const answerMatch = fullOutput.match(/;; ANSWER SECTION:\n([\s\S]*?)(?:\n;;|\n*$)/);
      let shortOutput = '';
      if (answerMatch) {
        shortOutput = answerMatch[1]
          .split('\n')
          .map(line => line.split(/\s+/).pop())
          .filter(Boolean)
          .join('\n');
      }

      return {
        success: true,
        output: fullOutput,
        shortOutput,
        domain: cleanDomain,
        recordType,
        resolver: resolverLabel
      };
    } catch (error) {
      // Timeout or non-zero exit (e.g. dig exit 9 = no reply from this server).
      // Record and fall through to the next resolver.
      lastError = error.message;
    } finally {
      releaseDigSlot();
    }
  }

  // Every attempt timed out / was refused. success:false so the handler does
  // NOT cache it (transient — caching would poison the domain for the TTL).
  // reason lets the summary flag likely-DEAD domains (SERVFAIL) apart from a
  // flaky link (timeout): SERVFAIL from a public resolver means it reached the
  // authoritative NS and got nothing valid — the domain, not our link, is broken.
  const reason = sawServfail ? 'SERVFAIL' : sawRefused ? 'REFUSED' : 'timeout';
  return {
    success: false,
    error: lastError,
    reason,
    domain: cleanDomain,
    recordType
  };
}

/**
 * Enhanced dry run callback factory for better nettools reporting
 * @param {Map} matchedDomains - The matched domains collection
 * @param {boolean} forceDebug - Debug logging flag
 * @returns {Function} Enhanced dry run callback
 */
function createEnhancedDryRunCallback(matchedDomains, forceDebug) {
  return (domain, tool, matchType, matchedTerm, details, additionalInfo = {}) => {
    const result = { 
      domain, 
      tool, 
      matchType, 
      matchedTerm, 
      details, 
      ...additionalInfo 
    };
    
    matchedDomains.get('dryRunNetTools').push(result);
    
    if (forceDebug) {
      const serverInfo = additionalInfo.server ? ` (server: ${additionalInfo.server})` : '';
      const timingInfo = additionalInfo.duration ? ` [${additionalInfo.duration}ms]` : '';
      console.log(formatLogMessage('debug', `[DRY RUN] NetTools match: ${domain} via ${tool.toUpperCase()} (${matchType})${serverInfo}${timingInfo}`));
    }
  };
}

/**
 * Creates a handler for network tools checks with enhanced error handling
 * @param {Object} config - Configuration object
 * @returns {Function} Async function that handles network tool lookups
 */
function createNetToolsHandler(config) {
  const {
    whoisTerms,
    whoisOrTerms,
    whoisDelay = DEFAULT_WHOIS_DELAY_MS,
    whoisServer,
    whoisServerMode = 'random',
    debugLogFile = null,
    digTerms,
    digOrTerms,
    digRecordType = 'A',
    digSubdomain = false,
    dryRunCallback = null,
    matchedDomains,
    addMatchedDomain,
    isDomainAlreadyDetected,
    getRootDomain,
    // Defaulted like every other option. Without this the whois branch threw
    // `Cannot read properties of undefined (reading 'whois_max_retries')` for any
    // caller that omitted it, and the catch below logged that at debug level only
    // -- so whois silently did nothing on a normal run. nwss always passes one, so
    // this was latent; the dig branch only touches siteConfig inside a forceDebug
    // guard, which is why it appeared to work without one.
    siteConfig = {},   // (EMPTY lives in smart-cache.js, not here; this destructure runs once per handler)
    // Optional batched writer for debugLogFile, supplied by nwss as
    // bufferedLogWrite. Without it this module appended each line with its own
    // fs.appendFileSync while nwss batched ITS lines every 2s into the same
    // file. Measured on a 40-URL --debug scan: 47 single-line appends from here
    // against 26 batched calls carrying 120 lines from nwss, and 26 of 167 lines
    // out of chronological order -- every inversion sitting exactly on a
    // nettools -> nwss boundary, none within either writer. A debug log whose
    // job is reconstructing what happened in what order should not be 15%
    // scrambled, and one syscall per line scales with domains x log lines.
    logWrite = null,
    processedWhoisDomains = new Set(), // Accept global sets, fallback to new for backward compatibility
    processedDigDomains = new Set(),
    dumpUrls,
    matchedUrlsLogFile,
    forceDebug,
    fs,
    // ignoreDomains guard: callers pass the live ignoreDomains list + matcher
    // so a domain that became ignored AFTER the request fired (e.g. via
    // ignoreDomainsByUrl on a sibling request, or _dynamicallyIgnoredDomains)
    // doesn't slip into matchedDomains during the async whois/dig window.
    // Both default to no-op so older callers without the kwargs still work.
    ignoreDomains = null,
    matchesIgnoreDomain = null
  } = config;
  
  const hasWhois = whoisTerms && Array.isArray(whoisTerms) && whoisTerms.length > 0;
  const hasWhoisOr = whoisOrTerms && Array.isArray(whoisOrTerms) && whoisOrTerms.length > 0;
  const hasDig = digTerms && Array.isArray(digTerms) && digTerms.length > 0;
  const hasDigOr = digOrTerms && Array.isArray(digOrTerms) && digOrTerms.length > 0;

  // Pre-lowercase search terms once per handler so the per-domain check loop
  // doesn't re-lowercase the same constants for every output it scans.
  const whoisTermsLower   = hasWhois   ? whoisTerms.map(t => t.toLowerCase())   : null;
  const whoisOrTermsLower = hasWhoisOr ? whoisOrTerms.map(t => t.toLowerCase()) : null;
  const digTermsLower     = hasDig     ? digTerms.map(t => t.toLowerCase())     : null;
  const digOrTermsLower   = hasDigOr   ? digOrTerms.map(t => t.toLowerCase())   : null;

  // Hoisted out of handleNetToolsCheck so the closure is constructed once per
  // handler rather than once per invocation. References forceDebug, debugLogFile,
  // and fs from the destructured config above.
  // level 'debug' (the default) prints only under --debug; 'warn' always prints.
  // Either way the line goes to debugLogFile -- the point being that a warning
  // emitted with a bare console.warn would be the one message MISSING from a log
  // file the user collected, while every routine line was in it.
  function logToConsoleAndFile(message, level = 'debug') {
    if (level === 'warn') {
      console.warn(formatLogMessage('warn', message));
    } else if (forceDebug) {
      console.log(formatLogMessage('debug', message));
    }
    if (debugLogFile && (logWrite || fs)) {
      try {
        const timestamp = new Date().toISOString();
        const cleanMessage = stripAnsiColors(message);
        const entry = `${timestamp} [${level} nettools] ${cleanMessage}\n`;
        // Share the caller's buffer when it has one, so these lines interleave
        // with its own in write order. Falls back to a direct append for a
        // caller that passes only `fs` (the shape this module shipped with).
        if (logWrite) logWrite(debugLogFile, entry);
        else fs.appendFileSync(debugLogFile, entry);
      } catch (_) {
        // Silently fail file logging to avoid disrupting whois operations
      }
    }
  }
  
  // Create config-aware cache keys for deduplication
  // Whois: Only include search terms + server (domain registry data is consistent across subdomains)
  const whoisConfigKey = JSON.stringify({
    terms: whoisTerms || [],
    orTerms: whoisOrTerms || [],
    server: whoisServer || 'default',
    serverMode: whoisServerMode || 'random'
  });
  // Dig: Include all config (DNS records can vary by specific subdomain)
  const digConfigKey = JSON.stringify({
    terms: digTerms || [],
    orTerms: digOrTerms || [],
    recordType: digRecordType,
    subdomain: digSubdomain
  });

  // Whois cache is global (globalWhoisResultCache) — shared across all handler instances
  // Whois data is per root domain and doesn't change based on search terms
  // Dig cache is global (globalDigResultCache) — shared across all handler instances
  // DNS results are the same regardless of search terms
  
  return async function handleNetToolsCheck(domain, fullSubdomain) {
    const originalDomain = fullSubdomain;

    // Check if domain was already detected (skip expensive operations)
    if (typeof isDomainAlreadyDetected === 'function' && isDomainAlreadyDetected(fullSubdomain)) {
      if (forceDebug) {
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Skipping already detected subdomain: ${fullSubdomain} (output domain: ${domain})`);
      }
      return;
    }

    // Determine which domain will be used for dig lookup
    const digDomain = digSubdomain && originalDomain ? originalDomain : domain;

    // For whois: use root domain only (whois data is consistent for entire
    // domain). Only compute it when whois is actually configured — getRootDomain
    // does a domain parse, so on a dig-only config (no whois/whois-or) this skips
    // a parse + string build on every single request. whoisRootDomain is only
    // ever read inside the whois branch, so the `domain` fallback is never used.
    const wantWhois = hasWhois || hasWhoisOr;
    const whoisRootDomain = wantWhois ? (getRootDomain ? getRootDomain(`http://${domain}`) : domain) : domain;

    // Check if we need to perform any lookups with appropriate deduplication
    // Whois: root domain + config (whois data same for sub.example.com and example.com)
    const whoisDedupeKey = wantWhois ? `${whoisRootDomain}:${whoisConfigKey}` : '';
    // Dig: specific subdomain + config (DNS records can differ between subdomains)
    const digDedupeKey = `${digDomain}:${digConfigKey}`;
    const needsWhoisLookup = wantWhois && !processedWhoisDomains.has(whoisDedupeKey);
    // .dnsignore: skip the dig for known-dead domains (equals or subdomain-of an
    // entry) BEFORE any lookup — no SERVFAIL noise, no failure count, not captured.
    const digIsIgnored = (hasDig || hasDigOr) && isDnsIgnored(digDomain);
    if (digIsIgnored) {
      // Counted outside the forceDebug gate: the per-skip line is debug
      // chatter, but the end-of-scan total is how a run without --debug shows
      // the list doing anything at all.
      digIgnoredDomains.add(digDomain);
      if (forceDebug) {
        logToConsoleAndFile(`${messageColors.highlight('[dig]')} Skipping ${digDomain} — matched .dnsignore`);
      }
    }
    const needsDigLookup = (hasDig || hasDigOr) && !processedDigDomains.has(digDedupeKey) && !digIsIgnored;

    // Claim the dedupe keys NOW, synchronously, before executeNetToolsLookup
    // hits its first await. These Sets are shared across all concurrent URL
    // handlers, so the .has() checks above and these .add() claims must sit in
    // the same uninterrupted synchronous span to be atomic. The whois claim
    // was already safe (its add ran before any await), but the dig claim used
    // to live AFTER the whois lookup's await — opening a window where a second
    // handler for the same domain passed the dig check before the first
    // claimed it, running dig twice. Claiming both here closes that window.
    // Matches the existing claim-before-lookup semantics (no rollback on
    // failure: a failed lookup still suppresses retries for the TTL).
    if (needsWhoisLookup) processedWhoisDomains.add(whoisDedupeKey);
    if (needsDigLookup) processedDigDomains.add(digDedupeKey);

    // Skip if we don't need to perform any lookups
    if (!needsWhoisLookup && !needsDigLookup) {
      if (forceDebug) {
        const whoisSkipped = (hasWhois || hasWhoisOr) ? `cached(${whoisRootDomain})` : 'n/a';
        const digSkipped = (hasDig || hasDigOr) ? `cached(${digDomain})` : 'n/a';
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Skipping duplicate lookups for ${domain} (whois: ${whoisSkipped}, dig: ${digSkipped})`);
      }
      return;
    }
    

    if (forceDebug) {
      const totalProcessed = processedWhoisDomains.size + processedDigDomains.size;
      logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Processing domain: ${domain} (whois: ${needsWhoisLookup ? whoisRootDomain : 'skip'}, dig: ${needsDigLookup ? digDomain : 'skip'}) (${totalProcessed} total processed)`);
    }

      // Log site-specific whois delay if different from default
      if (forceDebug && whoisDelay !== 3000) {
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Using site-specific whois delay: ${whoisDelay}ms`);
      }

    // Wrap entire function in timeout protection (single timer)
    let overallTimeoutId;
    return Promise.race([
      (async () => {
        try { return await executeNetToolsLookup(); }
        finally { clearTimeout(overallTimeoutId); }
      })(),
      new Promise((_, reject) => {
        overallTimeoutId = setTimeout(() => reject(new Error('NetTools overall timeout')), 65000);
        // unref so a still-pending overall timeout (handler returned via
        // drain at 3s but the lookup is technically still in-flight) can't
        // hold the event loop alive for the full 65s on scan exit. The
        // finally on the inner promise still clearTimeouts on natural
        // completion, so this only matters for the genuinely-hung case.
        if (typeof overallTimeoutId.unref === 'function') overallTimeoutId.unref();
      })
    ]).catch(err => {
      if (forceDebug) {
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} ${err.message} for ${domain}, continuing...`);
      }
    });
    
    async function executeNetToolsLookup() {
    
    try {
      let whoisMatched = false;
      let whoisOrMatched = false;
      let digMatched = false;
      let digOrMatched = false;
      
      // Debug logging for digSubdomain logic
      if (forceDebug) {
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} digSubdomain setting: ${digSubdomain}`);
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} domain parameter: ${domain}`);
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} originalDomain parameter: ${originalDomain}`);
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Final digDomain will be: ${digDomain}`);
        if (whoisServer) {
          const serverInfo = Array.isArray(whoisServer) 
            ? `randomized from [${whoisServer.join(', ')}]` 
            : whoisServer;
          logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Custom whois server: ${serverInfo}`);
        }
      }
      
      // Enhanced dry run logging
      if (dryRunCallback && forceDebug) {
        logToConsoleAndFile(`${messageColors.highlight('[nettools-dryrun]')} Processing ${domain} (original: ${originalDomain})`);

        // Show what checks will be performed
        const checksToPerform = [];
        if (hasWhois) checksToPerform.push('whois-and');
        if (hasWhoisOr) checksToPerform.push('whois-or');
        if (hasDig) checksToPerform.push('dig-and');
        if (hasDigOr) checksToPerform.push('dig-or');
        logToConsoleAndFile(`${messageColors.highlight('[nettools-dryrun]')} Will perform: ${checksToPerform.join(', ')}`);
        
        // Show which domain will be used for dig
        if (hasDig || hasDigOr) {
          logToConsoleAndFile(`${messageColors.highlight('[dig-dryrun]')} Will check ${digDomain} (${digSubdomain ? 'subdomain mode' : 'root domain mode'})`);
        }
        
        // Show whois server selection
        if (hasWhois || hasWhoisOr) {
          const selectedServer = selectWhoisServer(whoisServer, whoisServerMode);
          const serverInfo = selectedServer ? selectedServer : 'system default';
          logToConsoleAndFile(`${messageColors.highlight('[whois-dryrun]')} Will use server: ${serverInfo}`);
        }
        
        // Show retry configuration in dry-run
        if (hasWhois || hasWhoisOr) {
          const maxRetries = siteConfig.whois_max_retries || DEFAULT_WHOIS_MAX_RETRIES;
          logToConsoleAndFile(`${messageColors.highlight('[whois-dryrun]')} Max retries: ${maxRetries}, timeout multiplier: ${siteConfig.whois_timeout_multiplier || 1.5}`);
        }
      }
      
      // Perform whois lookup if either whois or whois-or is configured
      if (needsWhoisLookup) {
        // Dedupe key already claimed up-front (before the first await) to keep
        // the has()/add() span atomic across concurrent handlers.

        // Check whois cache first - cache key includes server for accuracy
        const selectedServer = selectWhoisServer(whoisServer, whoisServerMode);
        const whoisCacheKey = `${whoisRootDomain}-${(selectedServer && selectedServer !== '') ? selectedServer : 'default'}`;
        const now = Date.now();
        let whoisResult = null;
        
        if (globalWhoisResultCache.has(whoisCacheKey)) {
          const cachedEntry = globalWhoisResultCache.get(whoisCacheKey);
          if (now - cachedEntry.timestamp < GLOBAL_WHOIS_CACHE_TTL) {
            if (forceDebug) {
              const age = Math.round((now - cachedEntry.timestamp) / 1000);
              const serverInfo = (selectedServer && selectedServer !== '') ? ` (server: ${selectedServer})` : ' (default server)';
              logToConsoleAndFile(`${messageColors.highlight('[whois-cache]')} Using cached result for ${whoisRootDomain}${serverInfo} [age: ${age}s]`);
            }
            // V8 Optimized: Object.assign is faster than spread for object merging
            whoisResult = Object.assign({}, cachedEntry.result, {
              fromCache: true,
              cacheAge: now - cachedEntry.timestamp,
              originalTimestamp: cachedEntry.timestamp
            });
            dnsCacheStats.whoisHits++;
            // Warm the resolved-hostnames index from disk-loaded entries.
            // Cached whois entries are pre-filtered for network errors at
            // write time, so every cached entry implies the domain has a
            // registrar record -- strong resolution signal.
            markResolved(whoisRootDomain);
          } else {
            // Cache expired, remove it
            globalWhoisResultCache.delete(whoisCacheKey);
            if (forceDebug) {
              logToConsoleAndFile(`${messageColors.highlight('[whois-cache]')} Cache expired for ${whoisRootDomain}, performing fresh lookup`);
            }
          }
        }
        
        // Perform fresh lookup if not cached
        if (!whoisResult) {
          // Deduplicate concurrent lookups — wait for in-flight request instead of starting a new one
          if (pendingWhoisLookups.has(whoisCacheKey)) {
            whoisResult = await pendingWhoisLookups.get(whoisCacheKey);
          } else {
            if (forceDebug) {
              const serverInfo = (selectedServer && selectedServer !== '') ? ` using server ${selectedServer}` : ' using default server';
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} Performing fresh whois lookup for ${whoisRootDomain}${serverInfo}`);
            }

            // Configure retry options based on site config or use defaults
            const retryOptions = {
              maxRetries: siteConfig.whois_max_retries || DEFAULT_WHOIS_MAX_RETRIES,
              timeoutMultiplier: siteConfig.whois_timeout_multiplier || 1.5,
              useFallbackServers: siteConfig.whois_use_fallback !== false, // Default true
              retryOnTimeout: siteConfig.whois_retry_on_timeout !== false, // Default true
              retryOnError: siteConfig.whois_retry_on_error === true // Default false
            };

            try {
              const lookupPromise = whoisLookupWithRetry(whoisRootDomain, 8000, whoisServer, forceDebug, retryOptions, whoisDelay, logToConsoleAndFile);
              pendingWhoisLookups.set(whoisCacheKey, lookupPromise);
              // try/finally so a rejected lookup still clears the pending
              // entry — see matching comment on pendingDigLookups below.
              try {
                whoisResult = await lookupPromise;
              } finally {
                pendingWhoisLookups.delete(whoisCacheKey);
              }

              // Cache successful results (and certain types of failures)
              if (whoisResult.success ||
                  (whoisResult.error && !whoisResult.isTimeout &&
                   !whoisResult.error.toLowerCase().includes('connection') &&
                   !whoisResult.error.toLowerCase().includes('network'))) {

                // `hostname` field is backwards-compat additive (see dig
                // write site for details).
                globalWhoisResultCache.set(whoisCacheKey, {
                  result: whoisResult,
                timestamp: now,
                hostname: whoisRootDomain
              });
              dnsCacheStats.whoisMisses++;
              pushFreshSample(dnsCacheStats.freshWhois, whoisRootDomain);
              // Only mark resolved on actual whois success -- a cached
              // "not found" / "no match" failure shouldn't claim resolution.
              if (whoisResult.success) markResolved(whoisRootDomain);

              if (forceDebug) {
                const cacheType = whoisResult.success ? 'successful' : 'failed';
                const serverInfo = selectedServer ? ` (server: ${selectedServer})` : ' (default server)';
                logToConsoleAndFile(`${messageColors.highlight('[whois-cache]')} Cached ${cacheType} result for ${whoisRootDomain}${serverInfo}`);
              }
            }
          } catch (whoisError) {
            // Handle exceptions from whois lookup
            if (forceDebug) {
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} Exception during lookup for ${whoisRootDomain}: ${whoisError.message}`);
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} Exception type: ${whoisError.constructor.name}`);
              if (whoisError.stack) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Stack trace: ${whoisError.stack.split('\n').slice(0, 3).join(' -> ')}`);
              }
            }
            
            // Log whois exceptions in dry run mode
            if (dryRunCallback && forceDebug) {
              logToConsoleAndFile(`${messageColors.highlight('[whois-dryrun]')} Exception for ${whoisRootDomain}: ${whoisError.message}`);
            }
            // Continue with dig if configured
            whoisResult = null; // Ensure we don't process a null result
          }
          }
        }
        
        // Process whois result (whether from cache or fresh lookup)
        if (whoisResult) {

          if (whoisResult.success) {
            // Lowercase the output ONCE. The AND check, OR check, and
            // matched-term find below each need a lowercased copy; doing it
            // per-check would re-allocate a multi-KB string each time, so
            // pre-lower here and let all three share a single allocation.
            const whoisOutputLower = whoisResult.output.toLowerCase();

            // Check AND terms if configured
            if (hasWhois) {
              whoisMatched = whoisTermsLower.every(t => whoisOutputLower.includes(t));
              if (whoisMatched && dryRunCallback) {
                dryRunCallback(domain, 'whois', 'AND logic', whoisTerms.join(', '), 'All terms found in whois data', {
                  server: whoisResult.whoisServer || 'default',
                  duration: whoisResult.duration,
                  fromCache: whoisResult.fromCache || false,
                  retryAttempts: whoisResult.retryInfo?.totalAttempts || 1
                });
              }
              if (forceDebug && siteConfig.verbose === 1) {
                logToConsoleAndFile(`${messageColors.highlight('[whois-and]')} Terms checked: ${whoisTerms.join(' AND ')}, matched: ${whoisMatched}`);
              }

            }

            // Check OR terms if configured
            if (hasWhoisOr) {
              whoisOrMatched = whoisOrTermsLower.some(t => whoisOutputLower.includes(t));
              if (whoisOrMatched && dryRunCallback) {
                const matchedIdx = whoisOrTermsLower.findIndex(t => whoisOutputLower.includes(t));
                const matchedTerm = whoisOrTerms[matchedIdx];
                dryRunCallback(domain, 'whois', 'OR logic', matchedTerm, 'Term found in whois data', {
                  server: whoisResult.whoisServer || 'default',
                  duration: whoisResult.duration,
                  fromCache: whoisResult.fromCache || false,
                  retryAttempts: whoisResult.retryInfo?.totalAttempts || 1
                });
              }

              if (forceDebug && siteConfig.verbose === 1) {
                logToConsoleAndFile(`${messageColors.highlight('[whois-or]')} Terms checked: ${whoisOrTerms.join(' OR ')}, matched: ${whoisOrMatched}`);
              }
            }
            
            if (forceDebug) {
              const serverUsed = whoisResult.whoisServer ? ` (server: ${whoisResult.whoisServer})` : ' (default server)';
              const retryInfo = whoisResult.retryInfo ? ` [${whoisResult.retryInfo.totalAttempts}/${whoisResult.retryInfo.maxAttempts} attempts]` : '';
              const cacheInfo = whoisResult.fromCache ? ` [CACHED - ${Math.round(whoisResult.cacheAge / 1000)}s old]` : '';
              const duration = whoisResult.fromCache ? `cached in 0ms` : `in ${whoisResult.duration}ms`;
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} Lookup completed for ${whoisRootDomain}${serverUsed} ${duration}${retryInfo}${cacheInfo}`);            
              
              if (whoisResult.retryInfo && whoisResult.retryInfo.retriedAfterFailure) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Success after retry - servers attempted: [${whoisResult.retryInfo.serversAttempted.map(s => s || 'default').join(', ')}]`);
              }
            }
          } else {
            // Enhanced error logging for failed whois lookups
            if (forceDebug) {
              const serverUsed = whoisResult.whoisServer ? ` (server: ${whoisResult.whoisServer})` : ' (default server)';
              const errorContext = whoisResult.isTimeout ? 'TIMEOUT' : 'ERROR';
              const retryInfo = whoisResult.retryInfo ? ` [${whoisResult.retryInfo.totalAttempts}/${whoisResult.retryInfo.maxAttempts} attempts]` : '';
              
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} ${errorContext}: Lookup failed for ${whoisRootDomain}${serverUsed} after ${whoisResult.duration}ms${retryInfo}`);
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} Command executed: ${whoisResult.command || 'unknown'}`);
              logToConsoleAndFile(`${messageColors.highlight('[whois]')} Error details: ${whoisResult.error}`);
              
              // Enhanced server debugging for failures
              if (whoisResult.whoisServer) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Failed server: ${whoisResult.whoisServer} (custom)`);
              } else {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Failed server: system default whois server`);
              }
              
              
              if (whoisResult.retryInfo) {
                if (whoisResult.retryInfo.allAttemptsFailed) {
                  logToConsoleAndFile(`${messageColors.highlight('[whois]')} All retry attempts failed. Servers tried: [${whoisResult.retryInfo.serversAttempted.map(s => s || 'default').join(', ')}]`);
                }
                
                if (whoisResult.retryInfo.retriedAfterFailure) {
                  logToConsoleAndFile(`${messageColors.highlight('[whois]')} Retries were attempted but ultimately failed`);
                }
              }
              
              if (whoisResult.isTimeout) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Timeout exceeded limit after all retry attempts`);
                if (Array.isArray(whoisServer) && whoisServer.length > 1) {
                  const remainingServers = whoisServer.filter(s => !whoisResult.retryInfo?.serversAttempted.includes(s));
                  if (remainingServers.length > 0) {
                    logToConsoleAndFile(`${messageColors.highlight('[whois]')} Unused servers from config: ${remainingServers.join(', ')}`);
                  }
                } else {
                  // Suggest alternative servers based on domain TLD
                  const suggestions = suggestWhoisServers(domain, whoisResult.whoisServer).slice(0, 3);
                  if (suggestions.length > 0) {
                    logToConsoleAndFile(`${messageColors.highlight('[whois]')} Suggested alternative servers: ${suggestions.join(', ')}`);
                  }
                }
                // Show specific rate limiting advice
                if (whoisResult.error.toLowerCase().includes('too fast') || whoisResult.error.toLowerCase().includes('rate limit')) {
                  logToConsoleAndFile(`${messageColors.highlight('[whois]')} Rate limiting detected - consider increasing delays or using different servers`);
                  logToConsoleAndFile(`${messageColors.highlight('[whois]')} Current server: ${whoisResult.whoisServer || 'default'} may be overloaded`);
                }
              }
              
              // Log specific error patterns
              if (whoisResult.error.toLowerCase().includes('connection refused')) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Connection refused - server may be down or blocking requests`);
              } else if (whoisResult.error.toLowerCase().includes('no route to host')) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} Network connectivity issue to whois server`);
              } else if (whoisResult.error.toLowerCase().includes('name or service not known')) {
                logToConsoleAndFile(`${messageColors.highlight('[whois]')} DNS resolution failed for whois server`);
              }
            }
            
            // Log whois failures in dry run mode  
            if (dryRunCallback && forceDebug) {
              const errorType = whoisResult.isTimeout ? 'TIMEOUT' : 'ERROR';
              logToConsoleAndFile(`${messageColors.highlight('[whois-dryrun]')} ${errorType}: ${whoisResult.error}`);
              if (whoisResult.retryInfo?.allAttemptsFailed) {
                logToConsoleAndFile(`${messageColors.highlight('[whois-dryrun]')} All ${whoisResult.retryInfo.totalAttempts} retry attempts failed`);
              }
            }
            // Don't return early - continue with dig if configured
          }
        }
        
        // Periodic whois cache cleanup. enforceCacheCap evicts expired
        // entries first; if still over MAX (all entries still within TTL
        // but too many), evicts the oldest by timestamp so the cap is
        // strictly enforced.
        {
          const ev = enforceCacheCap(globalWhoisResultCache, GLOBAL_WHOIS_CACHE_MAX, GLOBAL_WHOIS_CACHE_TTL);
          if (forceDebug && (ev.expired + ev.overflow) > 0) {
            logToConsoleAndFile(`${messageColors.highlight('[whois-cache]')} Pruned ${ev.expired} expired + ${ev.overflow} overflow entries, cache size: ${globalWhoisResultCache.size}`);
          }
        }
      }
      
      // Perform dig lookup if configured
      if (needsDigLookup) {
        // Dedupe key already claimed up-front (before the first await) to keep
        // the has()/add() span atomic across concurrent handlers — this used
        // to claim here, after the whois await, which left the race window.

        if (forceDebug) {
          const digTypes = [];
          if (hasDig) digTypes.push('dig-and');
          if (hasDigOr) digTypes.push('dig-or');
          logToConsoleAndFile(`${messageColors.highlight('[dig]')} Performing dig lookup for ${digDomain} (${digRecordType}) [${digTypes.join(' + ')}]${digSubdomain ? ' [subdomain mode]' : ''}`);
        }
        
        try {
          // Holds the root-dig failure sample until AFTER the subdomain fallback
          // below — so a candidate recovered on its real requested name isn't
          // counted/reported as a failure. Null unless the fresh root lookup failed.
          let digFailPending = null;
          // Check dig cache first to avoid redundant dig operations
          const digCacheKey = `${digDomain}-${digRecordType}`;
          const now = Date.now();
          let digResult = null;
          
          if (globalDigResultCache.has(digCacheKey)) {
            const cachedEntry = globalDigResultCache.get(digCacheKey);
            if (now - cachedEntry.timestamp < GLOBAL_DIG_CACHE_TTL) {
              if (forceDebug) {
                logToConsoleAndFile(`${messageColors.highlight('[dig-cache]')} Using cached result for ${digDomain} (${digRecordType}) [age: ${Math.round((now - cachedEntry.timestamp) / 1000)}s]`);
              }
              digResult = cachedEntry.result;
              dnsCacheStats.digHits++;
              // Warm the resolved-hostnames index from disk-loaded entries.
              // No-op if already present.
              if (digResult.success && digOutputIndicatesResolution(digResult.output)) {
                markResolved(digDomain);
              }
            } else {
              // Cache expired, remove it
              globalDigResultCache.delete(digCacheKey);
            }
          }
          
          if (!digResult) {
            // Deduplicate concurrent lookups — wait for in-flight request instead of starting a new one
            if (pendingDigLookups.has(digCacheKey)) {
              digResult = await pendingDigLookups.get(digCacheKey);
            } else {
              const lookupPromise = digLookup(digDomain, digRecordType, 5000);
              pendingDigLookups.set(digCacheKey, lookupPromise);
              // try/finally so a rejected lookup still clears the pending
              // entry — otherwise the Map would retain a rejected-Promise
              // entry forever and any subsequent caller for the same key
              // would await that rejection.
              try {
                digResult = await lookupPromise;
              } finally {
                pendingDigLookups.delete(digCacheKey);
              }

              // Cache the result for future use. `hostname` field is
              // backwards-compat additive: old code reading new cache
              // ignores it; new code reading old cache (no field) falls
              // back to lazy on-hit population in the cache-hit branch.
              //
              // Only cache a SUCCESSFUL dig. A timeout/error (success:false) is
              // transient — caching it would poison the domain for the full
              // cache TTL (28d when persisted via --dns-cache), so a host that
              // resolves fine on the next attempt keeps getting dropped. (An
              // NXDOMAIN is success:true with NXDOMAIN in the body — a real
              // answer — so it's correctly still cached.)
              if (digResult.success) {
                globalDigResultCache.set(digCacheKey, {
                  result: digResult,
                  timestamp: now,
                  hostname: digDomain
                });
              } else {
                // Fresh lookup exhausted every attempt (UDP failover + TCP
                // fallback) without an answer. DEFER counting it until after the
                // subdomain fallback — a candidate whose apex is dead but whose
                // requested subdomain resolves must not be reported as a failure.
                digFailPending = {
                  sample: `${digDomain} (${digRecordType}${digResult.reason ? ', ' + digResult.reason : ''})`,
                  domain: digDomain,
                  reason: digResult.reason
                };
              }
              dnsCacheStats.digMisses++;
              pushFreshSample(dnsCacheStats.freshDig, `${digDomain} (${digRecordType})`);
              // Index hostname IF dig actually proved resolution -- NXDOMAIN
              // responses arrive as success:true with NXDOMAIN in the body,
              // so digOutputIndicatesResolution is the real gate.
              if (digResult.success && digOutputIndicatesResolution(digResult.output)) {
                markResolved(digDomain);
              }

              if (forceDebug && digResult.success) {
                logToConsoleAndFile(`${messageColors.highlight('[dig-cache]')} Cached new result for ${digDomain} (${digRecordType})`);
              }
            }
          }
          
          if (digResult.success) {
            // Lowercase the output ONCE — see matching comment in the whois
            // branch above for rationale.
            const digOutputLower = digResult.output.toLowerCase();

            // Check AND terms if configured
            if (hasDig) {
              digMatched = digTermsLower.every(t => digOutputLower.includes(t));
              if (digMatched && dryRunCallback) {
                dryRunCallback(domain, 'dig', 'AND logic', digTerms.join(', '), `All terms found in ${digRecordType} records`, {
                  queriedDomain: digDomain,
                  recordType: digRecordType,
                  subdomainMode: digSubdomain
                });
              }
            }

            // Check OR terms if configured
            if (hasDigOr) {
              digOrMatched = digOrTermsLower.some(t => digOutputLower.includes(t));
              if (digOrMatched && dryRunCallback) {
                const matchedIdx = digOrTermsLower.findIndex(t => digOutputLower.includes(t));
                const matchedTerm = digOrTerms[matchedIdx];
                dryRunCallback(domain, 'dig', 'OR logic', matchedTerm, `Term found in ${digRecordType} records`, {
                  queriedDomain: digDomain,
                  recordType: digRecordType,
                  subdomainMode: digSubdomain
                });
              }
            }
            
            if (forceDebug) {
              if (siteConfig.verbose === 1) {
                if (hasDig) logToConsoleAndFile(`${messageColors.highlight('[dig-and]')} Terms checked: ${digTerms.join(' AND ')}, matched: ${digMatched}`);
                if (hasDigOr) logToConsoleAndFile(`${messageColors.highlight('[dig-or]')} Terms checked: ${digOrTerms.join(' OR ')}, matched: ${digOrMatched}`);
              }
              logToConsoleAndFile(`${messageColors.highlight('[dig]')} Lookup completed for ${digDomain}${digResult.resolver ? ` via ${digResult.resolver}` : ''}, dig-and: ${digMatched}, dig-or: ${digOrMatched}`);
              if (siteConfig.verbose === 1) {
                if (hasDig) logToConsoleAndFile(`${messageColors.highlight('[dig]')} AND terms: ${digTerms.join(', ')}`);
                if (hasDigOr) logToConsoleAndFile(`${messageColors.highlight('[dig]')} OR terms: ${digOrTerms.join(', ')}`);
                logToConsoleAndFile(`${messageColors.highlight('[dig]')} Short output: ${digResult.shortOutput}`);
              }
            }
          } else {
            if (forceDebug) {
              logToConsoleAndFile(`${messageColors.highlight('[dig]')} Lookup failed for ${digDomain}: ${digResult.error}`);
            }
            
            // Log dig failures in dry run mode
            if (dryRunCallback && forceDebug) {
              logToConsoleAndFile(`${messageColors.highlight('[dig-dryrun]')} Failed: ${digResult.error}`);
            }
          }

          // Subdomain fallback: the root-dig above didn't confirm, but the
          // request was to a DISTINCT subdomain whose DNS can differ from a
          // dead/parked apex (SERVFAIL or no-A at the root, live on the sub).
          // Only in default root-dig mode (digSubdomain:false). Re-dig the exact
          // requested name before giving up, so a subdomain-served ad domain
          // isn't dropped and the failure report doesn't mislabel it dead.
          // Split so the .dnsignore skip HERE is counted too. The gate above
          // only sees digDomain (the root in default mode), so an entry naming
          // a subdomain — `sub.example.invalid` with the apex unlisted — let
          // the root dig run, suppressed the subdomain dig here, and reported
          // 0 skipped. Equivalent by construction: within subWouldDig's terms
          // `!subIgnored` is exactly the `!isDnsIgnored(originalDomain)` it
          // replaces.
          const subWouldDig = (hasDig || hasDigOr) && !digMatched && !digOrMatched && !digSubdomain
              && originalDomain && originalDomain !== digDomain;
          const subIgnored = subWouldDig && isDnsIgnored(originalDomain);
          if (subIgnored) digIgnoredDomains.add(originalDomain);
          if (subWouldDig && !subIgnored) {
            const subKey = `${originalDomain}-${digRecordType}`;
            const subNow = Date.now();
            let subRes = null;
            if (globalDigResultCache.has(subKey)) {
              const e = globalDigResultCache.get(subKey);
              if (subNow - e.timestamp < GLOBAL_DIG_CACHE_TTL) { subRes = e.result; dnsCacheStats.digHits++; }
              else globalDigResultCache.delete(subKey);
            }
            if (!subRes) {
              if (pendingDigLookups.has(subKey)) {
                subRes = await pendingDigLookups.get(subKey);
              } else {
                const subPromise = digLookup(originalDomain, digRecordType, 5000);
                pendingDigLookups.set(subKey, subPromise);
                try { subRes = await subPromise; } finally { pendingDigLookups.delete(subKey); }
                if (subRes.success) globalDigResultCache.set(subKey, { result: subRes, timestamp: subNow, hostname: originalDomain });
                dnsCacheStats.digMisses++;
                pushFreshSample(dnsCacheStats.freshDig, `${originalDomain} (${digRecordType})`);
                if (subRes.success && digOutputIndicatesResolution(subRes.output)) markResolved(originalDomain);
              }
            }
            if (subRes && subRes.success) {
              const subLo = subRes.output.toLowerCase();
              if (hasDig) digMatched = digTermsLower.every(t => subLo.includes(t));
              if (hasDigOr) digOrMatched = digOrTermsLower.some(t => subLo.includes(t));
              if (digMatched || digOrMatched) {
                digFailPending = null; // recovered on the real requested name — not a failure
                // Mirror the primary dry-run callback so a subdomain-recovered
                // match is recorded in dry-run output, not just on real runs.
                if (dryRunCallback) {
                  if (hasDig && digMatched) {
                    dryRunCallback(domain, 'dig', 'AND logic', digTerms.join(', '), `All terms found in ${digRecordType} records (via subdomain ${originalDomain})`, { queriedDomain: originalDomain, recordType: digRecordType, subdomainMode: true });
                  }
                  if (hasDigOr && digOrMatched) {
                    const oi = digOrTermsLower.findIndex(t => subLo.includes(t));
                    dryRunCallback(domain, 'dig', 'OR logic', digOrTerms[oi], `Term found in ${digRecordType} records (via subdomain ${originalDomain})`, { queriedDomain: originalDomain, recordType: digRecordType, subdomainMode: true });
                  }
                }
                if (forceDebug) logToConsoleAndFile(`${messageColors.highlight('[dig]')} Root ${digDomain} didn't confirm; recovered via requested subdomain ${originalDomain}`);
              }
            }
          }

          // Deferred failure accounting: only now — after the subdomain fallback
          // had its chance — do we know the candidate is truly unconfirmable.
          if (digFailPending) {
            dnsCacheStats.digFailures++;
            pushFreshSample(dnsCacheStats.digFailedSamples, digFailPending.sample);
            // Only a DEAD signal (SERVFAIL/REFUSED) is an auto-.dnsignore
            // candidate; a timeout is flaky-link (possibly live) — never auto-add.
            if (digFailPending.reason === 'SERVFAIL' || digFailPending.reason === 'REFUSED') {
              digDeadCandidates.add(digFailPending.domain);
            }
          }
        } catch (digError) {
          if (forceDebug) {
            logToConsoleAndFile(`${messageColors.highlight('[dig]')} Exception during lookup for ${digDomain}: ${digError.message}`);
          }
          
          // Log dig exceptions in dry run mode
          if (dryRunCallback && forceDebug) {
            logToConsoleAndFile(`${messageColors.highlight('[dig-dryrun]')} Exception: ${digError.message}`);
          }
        }
        
        // Periodic dig cache cleanup. Same enforce-cap pattern as whois.
        {
          const ev = enforceCacheCap(globalDigResultCache, GLOBAL_DIG_CACHE_MAX, GLOBAL_DIG_CACHE_TTL);
          if (forceDebug && (ev.expired + ev.overflow) > 0) {
            logToConsoleAndFile(`${messageColors.highlight('[dig-cache]')} Pruned ${ev.expired} expired + ${ev.overflow} overflow entries, cache size: ${globalDigResultCache.size}`);
          }
        }
      }
      
      // Domain matches if any of these conditions are true:
      let shouldMatch = false;
      
      if (hasWhois && !hasWhoisOr && !hasDig && !hasDigOr) {
        shouldMatch = whoisMatched;
      } else if (!hasWhois && hasWhoisOr && !hasDig && !hasDigOr) {
        shouldMatch = whoisOrMatched;
      } else if (!hasWhois && !hasWhoisOr && hasDig && !hasDigOr) {
        shouldMatch = digMatched;
      } else if (!hasWhois && !hasWhoisOr && !hasDig && hasDigOr) {
        shouldMatch = digOrMatched;
      } else {
        // Multiple checks configured - ALL must pass
        shouldMatch = true;
        if (hasWhois) shouldMatch = shouldMatch && whoisMatched;
        if (hasWhoisOr) shouldMatch = shouldMatch && whoisOrMatched;
        if (hasDig) shouldMatch = shouldMatch && digMatched;
        if (hasDigOr) shouldMatch = shouldMatch && digOrMatched;
      }
      
      if (shouldMatch) {
        // Add to matched domains only if not in dry run mode
        if (dryRunCallback) {
          // In dry run mode, the callback has already been called above
          // Add comprehensive dry run logging
          if (forceDebug) {
            const matchType = [];
            if (hasWhois && whoisMatched) matchType.push('whois-and');
            if (hasWhoisOr && whoisOrMatched) matchType.push('whois-or');
            if (hasDig && digMatched) matchType.push(digSubdomain ? 'dig-and-subdomain' : 'dig-and');
            if (hasDigOr && digOrMatched) matchType.push(digSubdomain ? 'dig-or-subdomain' : 'dig-or');
            logToConsoleAndFile(`${messageColors.highlight('[nettools-dryrun]')} ${domain} would match via ${matchType.join(' + ')}`);
          }

          // Show what adblock rule would be generated
          if (forceDebug) {
            const adblockRule = `||${domain}^`;
            logToConsoleAndFile(`${messageColors.highlight('[nettools-dryrun]')} Would generate adblock rule: ${adblockRule}`);
          }
          // No need to add to matched domains
        } else {
          // Re-check ignoreDomains right before adding — the async whois/dig
          // window may have classified this domain as ignored since the
          // request-time gate ran. Mirrors curl.js/grep.js/searchstring.js.
          if (typeof matchesIgnoreDomain === 'function' && matchesIgnoreDomain(domain, ignoreDomains)) {
            if (forceDebug) {
              logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Skipping ${domain}: now in ignoreDomains (post-whois/dig)`);
            }
          } else if (typeof addMatchedDomain === 'function') {
            addMatchedDomain(domain, null, fullSubdomain);
          } else if (matchedDomains && typeof matchedDomains.add === 'function') {
            matchedDomains.add(domain);
          } else {
            // No sink at all. This used to be an unguarded matchedDomains.add(),
            // which threw `Cannot read properties of undefined (reading 'add')`
            // into the handler's catch -- logged at debug level, so a confirmed
            // match vanished without a trace. nwss always passes a sink, so this
            // is a library-caller mistake: say so, rather than dropping the match
            // silently or dying mid-path.
            logToConsoleAndFile(`${messageColors.highlight('[nettools]')} ${domain} matched but no addMatchedDomain/matchedDomains sink was provided -- dropping it`, 'warn');
          }
        }
        
        const simplifiedUrl = config.currentUrl ? getRootDomain(config.currentUrl) : 'unknown';
        
        if (siteConfig.verbose === 1) {
          const matchType = [];
          if (hasWhois && whoisMatched) matchType.push('whois-and');
          if (hasWhoisOr && whoisOrMatched) matchType.push('whois-or');
          if (hasDig && digMatched) matchType.push(digSubdomain ? 'dig-and-subdomain' : 'dig-and');
          if (hasDigOr && digOrMatched) matchType.push(digSubdomain ? 'dig-or-subdomain' : 'dig-or');
          logToConsoleAndFile(`[${simplifiedUrl}] ${domain} matched via ${matchType.join(' + ')}`);
        }
        
        if (dumpUrls && matchedUrlsLogFile && fs) {
          const timestamp = new Date().toISOString();
          const matchType = [];
          if (hasWhois && whoisMatched) matchType.push('whois-and');
          if (hasWhoisOr && whoisOrMatched) matchType.push('whois-or');
          if (hasDig && digMatched) matchType.push(digSubdomain ? 'dig-and-subdomain' : 'dig-and');
          if (hasDigOr && digOrMatched) matchType.push(digSubdomain ? 'dig-or-subdomain' : 'dig-or');
          
          // Add whois server info to log if custom server was used
          const serverInfo = whoisServer ? ` (whois-server: ${selectWhoisServer(whoisServer)})` : '';
          // Shared buffer, same reason as logToConsoleAndFile above: nwss
          // writes this file through bufferedLogWrite, so a direct append here
          // landed out of order against its own lines.
          const matchLogEntry = `${timestamp} [match][${simplifiedUrl}] ${domain} (${matchType.join(' + ')})${serverInfo}\n`;
          if (logWrite) logWrite(matchedUrlsLogFile, matchLogEntry);
          else fs.appendFileSync(matchedUrlsLogFile, matchLogEntry);
        }
      }
      
    } catch (timeoutError) {
      if (timeoutError.message.includes('NetTools overall timeout')) {
        if (forceDebug) {
          logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Overall timeout for domain ${domain}: ${timeoutError.message}`);
        }
        return;
      }
      // NOT debug-gated: everything above is either an expected lookup failure
      // (handled inline, returning success:false) or the overall timeout handled
      // just above, so reaching here means something unexpected threw -- a coding
      // error or a bad config shape. Hiding that behind --debug is how a TypeError
      // in the whois path could stop whois working with no visible output at all.
      logToConsoleAndFile(`${messageColors.highlight('[nettools]')} Unexpected error processing ${domain}: ${timeoutError.message}`, 'warn');
      if (forceDebug && timeoutError.stack) {
        logToConsoleAndFile(`${messageColors.highlight('[nettools]')} ${timeoutError.stack.split('\n').slice(1, 4).join(' | ')}`);
      }
   }
      

   } // End of executeNetToolsLookup function
  };
}

// Public surface kept narrow on purpose -- only what nwss.js actually
// imports (verified via repo-wide grep). Internal helpers
// (whoisLookup, whoisLookupWithRetry, digLookup, selectWhoisServer,
// getCommonWhoisServers, suggestWhoisServers, execFileWithTimeout,
// markResolved, digOutputIndicatesResolution, loadDiskCache,
// saveDiskCache, enforceCacheCap, stripAnsiColors) stay as module-local
// functions -- move back to module.exports only if a new external
// consumer appears. The dropped `execWithTimeout` was also the
// "// Export for testing" entry; there's no test suite, so the export
// was load-bearing for nothing.
module.exports = {
  createNetToolsHandler,
  createEnhancedDryRunCallback,
  validateWhoisAvailability,
  validateDigAvailability,
  enableDiskCache,
  getDnsCacheStats,
  // Route dig through the --dns resolver(s) instead of the system resolver.
  setDigResolvers,
  // Cap concurrent dig subprocesses (dig_max_concurrent; default 6, 0 = uncapped).
  setDigConcurrency,
  // Extra TCP dig retries on total failure (dig_retry_failed; default 0 = off).
  setDigExtraRetries,
  // Backoff before each extra retry (dig_retry_backoff; default 3000ms, cap 60s).
  setDigRetryBackoff,
  // Generic disk-cache primitives (atomic write, TTL/size-bounded) — reused by
  // nwss.js to persist the DNS pre-check negative cache under --dns-cache.
  loadDiskCache,
  saveDiskCache,
  // Load the user-maintained .dnsignore (domains to skip dig confirmation on).
  loadDnsIgnore,
  // Append this run's newly-detected dead (SERVFAIL/REFUSED) domains to
  // .dnsignore, deduped — for --dnsignore-auto.
  appendDnsIgnore,
  // Resolved-hostnames index for the DNS pre-check optimization.
  // nwss.js's per-task pre-check consults this BEFORE calling resolve4
  // so hosts already proven live by dig or whois (within their 20h
  // cache TTL) skip the c-ares call entirely.
  domainKnownToResolve
};