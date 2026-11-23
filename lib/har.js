/**
 * har.js — read a browser-exported HAR and match its requests the way a live
 * scan would.
 *
 * Why this exists: some request chains only appear in a REAL browser with a
 * real content blocker installed. Anti-adblock loaders of the AdShield family
 * serve a fallback list (cdn-apex.example -> apex-two.example -> apex-three.example),
 * and only the first host has ever been reproduced locally.
 *
 * What does NOT explain it: CDP request interception. That was the working
 * theory across twelve puppeteer configurations, and a thirteenth disproved it
 * -- a declarativeNetRequest extension, which cancels inside Chrome's own
 * network stack exactly as uBO does and is indistinguishable from it to the
 * page, blocked cdn-apex.example with a real ERR_BLOCKED_BY_CLIENT and the loader
 * still never requested apex-two.example. So the block is not what drives the
 * rotation, and whatever does has not been identified. Capture from the real
 * browser rather than trying to reproduce the chain.
 *
 * A HAR saved from that browser carries what the scanner cannot reach itself,
 * and this module feeds it through the same matching rules the live path uses
 * so the output is identical in shape.
 *
 * Firefox HARs carry no _resourceType (that is a Chrome extension to the
 * format), so the type is taken from the request's Sec-Fetch-Dest header,
 * which is present on most entries, and derived from the response mimeType
 * otherwise.
 */

const fs = require('fs');
const psl = require('psl');
const net = require('net');
const { constants: { MAX_STRING_LENGTH } } = require('buffer');
const { outputKeyFromUrl, matchesIgnoreDomain } = require('./output');
// ONE compiler for a config key's regex list, shared with the live scan --
// having two is how `blocked` came to mean different things on the two paths.
const { compilePatternList, compileSitePattern } = require('./pattern-list');

// Sec-Fetch-Dest values -> the resourceTypes nwss configs use.
const DEST_TO_TYPE = {
  script: 'script', style: 'stylesheet', image: 'image', font: 'font',
  document: 'document', iframe: 'subdocument', frame: 'subdocument',
  empty: 'xhr', object: 'other', embed: 'other', video: 'media',
  audio: 'media', track: 'media', worker: 'script', sharedworker: 'script',
  serviceworker: 'script', manifest: 'other', report: 'ping'
};

const MIME_TO_TYPE = [
  [/^text\/css/, 'stylesheet'],
  [/javascript|ecmascript/, 'script'],
  [/^image\//, 'image'],
  [/^font\/|application\/(x-)?font|\.woff/, 'font'],
  [/^text\/html/, 'document'],
  [/^(audio|video)\//, 'media'],
  [/json|xml/, 'xhr']
];

// THE one root-domain derivation. nwss.js had its own memoized copy of this
// function, verdict-identical across 26 hosts (IP literals, trailing dot, IDN,
// bare public suffixes, user.github.io) but with its own cache and its own
// bugs to fix twice -- which is the shape CLAUDE.md already calls out as "one
// function living in two files diverging on one format is what let this
// through". nwss.js now imports this one.
//
// psl.parse walks the Public Suffix List, and both sides ask the same question
// thousands of times over a few dozen distinct hosts. A capture: parseHar()
// calls this once per entry, matchEntries() and selectSitesForCapture() ask
// again -- 14.5ms of a 39ms parse on a 3000-entry HAR across 60 hosts, 0.9ms
// cached. A live scan: the request handlers derive the root of EVERY request,
// and a page hits the same few CDN/analytics/ad hosts over and over.
//
// Sound to cache because the answer is a pure function of the hostname -- the
// list is compiled into the psl package, not read at runtime. The cap is
// 20000 with oldest-first eviction (nwss.js's copy held 5000 and cleared the
// lot); with flat keys an entry is ~60 bytes, so the ceiling is ~1.2MB, which
// is the trade for never re-walking the list on a long scan.
const rootDomainCache = new Map();
const ROOT_DOMAIN_CACHE_MAX = 20000;

// V8 keeps a substring as a SlicedString referencing its PARENT, and every
// caller here reaches this with `new URL(someUrl).hostname` -- which is such a
// slice. A cache entry outlives the url it was cut from, so storing the slice
// pins that url for the life of the cache: measured at 20000 hosts whose urls
// carried a 4KB query string, 79.6MB retained where the hostnames themselves
// need 1.1MB. The same trap mozlog.js documents, one module over, which is why
// this uses mozlog's own idiom -- `(' ' + s).slice(1)`, ~2ms per 200k strings
// and verified to break the reference. It runs once per cache MISS, not per
// call, since a lookup hashes by content and does not care which kind of
// string it is handed.
const flat = s => (' ' + s).slice(1);

function rootDomainForHost(hostname) {
  if (!hostname) return '';
  const cached = rootDomainCache.get(hostname);
  if (cached !== undefined) return cached;
  // Flattened BEFORE psl sees it, so the root it derives is a slice of this
  // short string rather than of the whole url.
  const host = flat(hostname);
  let root;
  // An IP literal has no public suffix, but psl treats the octets as labels
  // and hands back the last two: '127.0.0.1' -> '0.1', '192.168.1.10' ->
  // '1.10'. That put junk like '||1.10^' in generated output, and merged
  // unrelated hosts sharing their final two octets (8.8.8.8 and 1.8.8.8 both
  // -> '8.8') into one identity. An IP is its own root.
  if (net.isIP(host)) {
    root = host;
  } else {
    // The catch is defensive: psl.parse is pure and hands back
    // {domain: null} for malformed input rather than throwing. Carried over
    // from nwss.js's copy of this function when the two were merged -- a
    // consolidation must not quietly drop the guard one side had.
    try {
      const parsed = psl.parse(host);
      root = (parsed && parsed.domain) || host;
    } catch {
      root = host;
    }
  }
  // Oldest-first eviction, the same shape as output.js's wildcard cache: a
  // long-running process must not accumulate one entry per host seen.
  if (rootDomainCache.size >= ROOT_DOMAIN_CACHE_MAX) {
    rootDomainCache.delete(rootDomainCache.keys().next().value);
  }
  rootDomainCache.set(host, root);
  return root;
}

/**
 * Derive a resourceType from request headers plus the response mime type.
 * Shared with netlog.js, which reaches the same two signals by a different
 * route -- keeping one copy so the two capture sources cannot classify the same
 * request differently.
 */
function typeFromHeaders(headerPairs, mimeType) {
  const headers = headerPairs || [];
  const dest = headers.find(h => h.name && h.name.toLowerCase() === 'sec-fetch-dest');
  if (dest && DEST_TO_TYPE[String(dest.value).toLowerCase()]) {
    return DEST_TO_TYPE[String(dest.value).toLowerCase()];
  }
  const mime = mimeType || '';
  for (const [re, t] of MIME_TO_TYPE) if (re.test(mime)) return t;
  return 'other';
}

function typeOf(entry) {
  return typeFromHeaders(
    (entry.request && entry.request.headers) || [],
    ((entry.response || {}).content || {}).mimeType || ''
  );
}

/**
 * Read and JSON.parse a HAR, reporting the two failures that are properties of
 * the FORMAT rather than of this file being broken.
 *
 * A HAR is one JSON document, so it has to be held whole -- unlike a net-log or
 * a MOZ_LOG, which lib/linereader.js streams in 4MB chunks. Two consequences
 * reach the user, and both used to surface as somebody else's error text:
 *
 *  - Over 512MiB (V8's maximum string length) it cannot be read AT ALL, and
 *    "Save All As HAR" includes response bodies, so that is reachable: a HAR
 *    with bodies measured 118MB for 3000 requests, and 564MB failed with
 *    `ERR_STRING_TOO_LONG` -- i.e. V8 internals, with no hint that another
 *    capture format of the same page would have worked.
 *  - A HAR is only valid once the save COMPLETES. A net-log survives a killed
 *    browser (netlog.js reports `truncated` and keeps what it has); half a HAR
 *    is not a HAR, and JSON.parse says only "Unexpected end of JSON input".
 *
 * Peak memory is ~3.5x the file either way (the string plus the object graph),
 * which is inherent to JSON.parse and is why the advice is to switch format
 * rather than to retry.
 *
 * @param {string} filePath - Path to the HAR
 * @returns {object} The parsed HAR document
 */
function parseHarJson(filePath) {
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ERR_STRING_TOO_LONG') {
      let sizeNote = '';
      try { sizeNote = `${(fs.statSync(filePath).size / 1048576).toFixed(0)}MB `; } catch { /* size is a nicety */ }
      throw new Error(
        `${filePath}: HAR too large to read (${sizeNote}> ${(MAX_STRING_LENGTH / 1048576).toFixed(0)}MB). ` +
        'A HAR is one JSON document and has to be held in memory whole. Re-save it ' +
        'without response bodies (Chrome: "Save all as HAR", not "with content"), or ' +
        'capture the same page as a Chrome net-log or Firefox MOZ_LOG -- both stream, ' +
        'so neither has this limit.'
      );
    }
    throw err;
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    // A complete HAR ends with the close of its top-level object. If this one
    // does not, the save never finished -- a different problem from malformed
    // JSON, and the only one of the two the user can fix by re-capturing.
    const looksTruncated = !/\}\s*$/.test(text.slice(-64));
    throw new Error(
      `${filePath}: not valid JSON (${err.message}).` +
      (looksTruncated
        ? ' The file ends mid-document, so the HAR was never finished -- DevTools ' +
          'writes it in one go when the save completes, and half a HAR is not a HAR. ' +
          'A Chrome net-log or Firefox MOZ_LOG of the same page survives a killed browser.'
        : '')
    );
  }
}

/**
 * Parse a HAR into a flat request list.
 * `blocked` is inferred from status 0, which is what a browser-side content
 * blocker produces for a cancelled request -- verified against a Firefox HAR
 * where uBO-blocked hosts carried status 0 while allowed ones carried 200/302.
 */
function parseHar(filePath) {
  const raw = parseHarJson(filePath);
  const log = raw.log || {};
  const pages = log.pages || [];
  const entries = (log.entries || []).map(e => {
    const url = (e.request && e.request.url) || '';
    let host = '';
    try { host = new URL(url).hostname; } catch { /* malformed, left blank */ }
    const status = (e.response && e.response.status);
    return {
      url, host,
      rootDomain: rootDomainForHost(host),
      status,
      blocked: status === 0,
      resourceType: typeOf(e),
      mimeType: ((e.response || {}).content || {}).mimeType || ''
    };
  }).filter(e => e.url && /^https?:/i.test(e.url));

  // Every page in the HAR, not just the first. Chrome's "Preserve log" keeps
  // recording across navigations, so a HAR can carry several pages and pages[0]
  // may belong to an entirely different site than the one being scanned.
  const pageUrls = pages.map(pg => (pg && pg.title) || '')
    .filter(t => /^https?:/i.test(t));

  return {
    pageUrl: (pages[0] && pages[0].title) || (entries[0] && entries[0].url) || '',
    pageUrls: pageUrls.length ? pageUrls : [(entries[0] && entries[0].url) || ''].filter(Boolean),
    creator: `${(log.creator || {}).name || '?'} ${(log.creator || {}).version || ''}`.trim(),
    entries
  };
}

/**
 * Apply a site config's matching rules to parsed HAR entries.
 * Mirrors the live path: filterRegex on the URL, resourceTypes, first/third
 * party relative to the page, and ignoreDomains. Returns the same
 * matchedDomains shape formatRules() expects -- a Map when resource types are
 * wanted (adblock_rules), otherwise a Set.
 */
/**
 * Whether rules are keyed on the full host instead of the registrable domain.
 *
 * Accepts 1 AND true, and is shared so the live scan and the capture path
 * cannot disagree. They did: this function's body lived here as an inline
 * `=== 1 || === true`, while nwss.js tested `subDomains === 1` only -- so
 * "subDomains": true preserved subdomains in a rule built from a capture and
 * was silently ignored in a live scan of the same config. The README documents
 * the field as `0 or 1`, which is exactly what makes `true` plausible to write.
 *
 * @param {object} siteConfig
 * @returns {boolean}
 */
function useSubDomainsFor(siteConfig = {}) {
  return siteConfig.subDomains === 1 || siteConfig.subDomains === true;
}

function matchEntries(entries, siteConfig = {}, options = {}) {
  const { pageUrl = '', ignoreDomains = [], includeBlocked = false,
          blocked = [], blockDomainsByUrl = [], ignoreDomainsByUrl = [] } = options;
  // The three keys a capture used to ignore entirely: the live path consumes
  // them in its request handler, which the capture branch returns long before
  // reaching, so one config behaved differently depending on which path ran it.
  //
  // What a recording can reproduce is the VERDICT, not the side effect. A
  // recorded page cannot be made to fetch a different host, so `blocked` can
  // never advance a fallback chain here the way request.abort() does live --
  // that is what the PAC walk and a live scan are for. What it CAN do is mark
  // those requests blocked, after which even_blocked decides whether they
  // count, which is exactly the live path's own output rule.
  // ignoreDomainsByUrl needs no side effect at all: it is pure analysis, so it
  // is reproduced exactly.
  // `blocked` is a REGEX list tested against the FULL REQUEST URL. That is what
  // --help documents (`blocked: "regex" or ["regex1", "regex2"]`) and what the
  // live path does -- `allBlockedRegexes[i].test(reqUrl)` at nwss.js:4562.
  //
  // It used to be matched against the HOSTNAME here, through the ignoreDomains
  // domain-list matcher, so only an entry that happened to be a bare hostname
  // behaved the same way on both paths. Measured on one 3-request HAR:
  // `bait.example` skipped the bait on both, while
  // `https:\/\/bait\.example\/ad\/banner\.js` -- the form the bait-flag
  // workflow documents, and a valid regex -- skipped NOTHING here and emitted
  // `||bait.example^`, a rule for the very host the config says to block. An
  // alternation like `(bait|loader)\.example` was inert the same way.
  //
  // Compiled through the shared compilePatternList(), so a pattern that cannot
  // compile is dropped with a named warning rather than throwing or vanishing
  // -- and so a WILDCARD entry (`*.ads.example`) is now dropped loudly here
  // exactly as it already was on the live path, instead of quietly working as
  // a glob on one path and not the other.
  const blockedRes   = compilePatternList('blocked', blocked, compileSitePattern);
  const blockUrlRes  = compilePatternList('blockDomainsByUrl', blockDomainsByUrl, compileSitePattern);
  const ignoreUrlRes = compilePatternList('ignoreDomainsByUrl', ignoreDomainsByUrl, compileSitePattern);
  // Pre-pass, deliberately: live, a root enters the dynamic ignore set the
  // moment a matching url is seen and applies for the REST of the scan. A
  // recording holds every url up front, so collecting the set before filtering
  // is the faithful equivalent -- doing it during the loop would let entry
  // order decide the result.
  //
  // blockDomainsByUrl needs the SAME pre-pass, for the same reason, and did not
  // have one: live, a url matching one of its patterns puts that request's
  // REGISTRABLE DOMAIN into _dynamicallyBlockedDomains (nwss.js:4509), and
  // every later request on that domain or a subdomain is aborted by the gate
  // below it (parent-walk, nwss.js:4525). The capture path marked only the
  // matching urls themselves, so the domain's OTHER requests stayed ordinary
  // traffic and could be emitted as rules -- the key reads as "block this
  // domain, identified by one of its urls" and behaved as "block these urls".
  // Collected up front for the ordering reason above: entry order must not
  // decide which of a domain's requests count.
  //
  // The set holds registrable domains only, so testing e.rootDomain against it
  // is exactly live's parent-walk of the full host (the only parent of a host
  // that can be a registrable domain is its own root), and it matches how the
  // ignore pre-pass directly above tests its own set.
  const dynamicIgnored = new Set();
  const dynamicBlocked = new Set();
  if (ignoreUrlRes.length || blockUrlRes.length) {
    for (const e of entries) {
      if (!e || !e.url || !e.rootDomain) continue;
      if (ignoreUrlRes.length && ignoreUrlRes.some(r => r.test(e.url))) {
        dynamicIgnored.add(e.rootDomain);
      }
      if (blockUrlRes.length && blockUrlRes.some(r => r.test(e.url))) {
        dynamicBlocked.add(e.rootDomain);
      }
    }
  }
  // filterRegex takes a string OR an array, exactly as the live scan does, with
  // regex_and choosing ALL vs ANY (default ANY, matching nwss.js:3331).
  // `new RegExp(array)` does NOT do this: it coerces the array to a
  // comma-joined string, so ["a$","b$"] compiled to /a$,b$/ and matched
  // nothing -- silently, with every url "considered" and none matched.
  const filterPatterns = siteConfig.filterRegex
    ? (Array.isArray(siteConfig.filterRegex) ? siteConfig.filterRegex : [siteConfig.filterRegex])
      .filter(Boolean).map(compileSitePattern)
    : [];
  const filterAnd = siteConfig.regex_and === true;
  const filterMatches = url => filterPatterns.length === 0 ||
    (filterAnd ? filterPatterns.every(r => r.test(url)) : filterPatterns.some(r => r.test(url)));
  const wantTypes = siteConfig.resourceTypes
    ? (Array.isArray(siteConfig.resourceTypes) ? siteConfig.resourceTypes : [siteConfig.resourceTypes])
    : null;
  const useSubDomains = useSubDomainsFor(siteConfig);
  // output_regex, on the same contract as the live scan: the matched URL's
  // capture becomes the rule key. Compiled here the way filterRegex above is --
  // a bad pattern disables the feature for this site rather than throwing,
  // because config-load validation (lib/validate_rules.js) has already warned
  // about it and a capture run should still produce its other rules.
  let outputRegex = null;
  if (siteConfig.output_regex) {
    try { outputRegex = compileSitePattern(siteConfig.output_regex); } catch { outputRegex = null; }
  }
  const wantFirstParty = siteConfig.firstParty !== false;
  const wantThirdParty = siteConfig.thirdParty !== false;
  let pageRoot = '';
  try { pageRoot = rootDomainForHost(new URL(pageUrl).hostname); } catch { /* none */ }

  const asMap = siteConfig.adblock_rules === true;
  const matched = asMap ? new Map() : new Set();
  // The real hostnames behind each output key, kept so a caller can run the
  // dig/whois confirmation the live path runs. The key is not always a
  // resolvable name -- output_regex rewrites it, and subDomains / rootDomain
  // collapse several hosts into one -- so a nettools check keyed on it alone
  // would dig the wrong thing or nothing at all.
  const hostsByKey = new Map();
  const stats = { total: entries.length, considered: 0, matched: 0, skippedBlocked: 0 };

  for (const e of entries) {
    // A blocked request never reached the network; by default it is evidence
    // about the blocker, not about the site, so it is not turned into a rule.
    // A request the CONFIG blocks counts the same way: the live path aborts it,
    // so a capture must treat it as blocked rather than as ordinary traffic.
    const cfgBlocked =
      (Boolean(e.url) && blockedRes.length > 0 && blockedRes.some(r => r.test(e.url))) ||
      // The triggering url itself, which live catches too: its own root goes
      // into the set and the gate runs immediately after the add.
      (Boolean(e.url) && blockUrlRes.length > 0 && blockUrlRes.some(r => r.test(e.url))) ||
      // ...and the rest of that domain's requests.
      (dynamicBlocked.size > 0 && dynamicBlocked.has(e.rootDomain));
    if ((e.blocked || cfgBlocked) && !includeBlocked) { stats.skippedBlocked++; continue; }
    if (!e.host) continue;
    if (dynamicIgnored.size > 0 && dynamicIgnored.has(e.rootDomain)) continue;
    // Shared with the live path's output gate rather than re-implemented: the
    // inline version here was exact-or-subdomain only, so a WILDCARD entry
    // (`*.ads.example`, which README documents) was honoured in a live scan
    // and silently inert from a capture -- the same class of divergence as
    // `subDomains: true` and `output_regex` once were. Plain patterns behave
    // identically (matchesIgnoreDomain's non-wildcard branch IS
    // `domain === pattern || domain.endsWith('.' + pattern)`), so this is
    // additive for every config that uses no wildcard.
    if (matchesIgnoreDomain(e.host, ignoreDomains)) continue;
    const isFirstParty = pageRoot && e.rootDomain === pageRoot;
    if (isFirstParty && !wantFirstParty) continue;
    if (!isFirstParty && !wantThirdParty) continue;
    if (wantTypes && !wantTypes.includes(e.resourceType)) continue;
    stats.considered++;
    if (!filterMatches(e.url)) continue;
    stats.matched++;
    const key = outputKeyFromUrl(e.url, outputRegex, useSubDomains ? e.host : e.rootDomain);
    if (asMap) {
      if (!matched.has(key)) matched.set(key, new Set());
      matched.get(key).add(e.resourceType);
    } else {
      matched.add(key);
    }
    if (!hostsByKey.has(key)) hostsByKey.set(key, new Set());
    hostsByKey.get(key).add(e.host);
  }
  return { matchedDomains: matched, hostsByKey, stats };
}

module.exports = { parseHar, matchEntries, rootDomainForHost, typeFromHeaders, useSubDomainsFor };
