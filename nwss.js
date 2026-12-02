// === Network scanner script (nwss.js) v2.0.51 ===

// puppeteer for browser automation, fs for file system operations, psl for domain parsing.
// const pLimit = require('p-limit'); // Will be dynamically imported
const useObscura = process.argv.includes('--use-obscura');
const useCloak = process.argv.includes('--use-cloak');
// An external stealth browser supplies its OWN identity, so nwss's injection
// has to stand down for every such browser. One named flag rather than a
// growing list of `!useObscura` tests at each site: the sites are three files
// apart, and adding a second browser by editing two of them is how the popup
// gate and the parser came to disagree about the same rule.
const externalStealth = useObscura || useCloak;
const usePuppeteerCore = process.argv.includes('--use-puppeteer-core') || useObscura;
// CloakBrowser is a drop-in Puppeteer replacement (it ships its own patched
// Chromium), so it swaps in at the require -- the same shape as puppeteer-core
// above and lib/adblock-rust.js. Optional dependency: a missing package must
// say so by name, because the alternative is a stack trace about a module
// nobody asked for. colorize is not loaded this early, hence plain console.
let puppeteer;
if (useCloak) {
  try {
    puppeteer = require('cloakbrowser/puppeteer');
  } catch (cloakErr) {
    console.error(`[nwss] --use-cloak needs the optional 'cloakbrowser' package: npm install cloakbrowser`);
    console.error(`[nwss]   (${cloakErr.message})`);
    process.exit(1);
  }
} else {
  puppeteer = usePuppeteerCore ? require('puppeteer-core') : require('puppeteer');
}
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createRotatingResolver, createDnsCircuitBreaker, parseDnsServers, isNonExistenceError, dohTemplatesForResolvers } = require('./lib/dns');
// Fetch/XHR interception + CSS element blocking: both are page injections that
// used to sit inline in processUrl.
const { installFetchXhrInterception, watchForReloadLoop } = require('./lib/eval-on-doc');
const { getCssBlockedSelectors, injectCssBlocking, applyCssBlockingNow } = require('./lib/css-blocking');
const { createGrepHandler, validateGrepAvailability } = require('./lib/grep');
const { compressMultipleFiles } = require('./lib/compress');
const { parseSearchStrings, createResponseHandler } = require('./lib/searchstring');
const { applyAllFingerprintSpoofing, acceptLanguageFor, USER_AGENT_COLLECTIONS, CHROME_BUILD, CHROME_GREASE_BRAND, CHROME_GREASE_VERSION, chromeClientHints } = require('./lib/fingerprint');
const { formatRules, handleOutput, getFormatDescription, outputKeyFromUrl } = require('./lib/output');
// Curl functionality (replace searchstring curl handler)
const { validateCurlAvailability, createCurlHandler: createCurlModuleHandler } = require('./lib/curl');
const { runProcess } = require('./lib/spawn-async');
// Rule validation
const { validateRulesetFile, validateFullConfig, testDomainValidation, cleanRulesetFile, normalizeSiteConfig } = require('./lib/validate_rules');
// CF Bypass
const { 
  handleCloudflareProtection,
  getCacheStats,
  clearDetectionCache,
  parallelChallengeDetection,
  getAggregateStats: getCloudflareAggregateStats,
  cleanup: cleanupCloudflareCache
} = require('./lib/cloudflare');
// FP Bypass
const { handleFlowProxyProtection, getFlowProxyTimeouts, getFlowProxyOverheadMs, attachFlowProxyHeaderListener } = require('./lib/flowproxy');
// ignore_similar rules
const { shouldIgnoreSimilarDomain, calculateSimilarity } = require('./lib/ignore_similar');
// Graceful exit
const { handleBrowserExit, cleanupChromeTempFiles, cleanupUserDataDir } = require('./lib/browserexit');
// Whois & Dig
const { createNetToolsHandler, createEnhancedDryRunCallback, validateWhoisAvailability, validateDigAvailability, enableDiskCache, getDnsCacheStats, domainKnownToResolve, loadDiskCache, saveDiskCache, setDigResolvers, setDigConcurrency, setDigExtraRetries, setDigRetryBackoff, loadDnsIgnore, appendDnsIgnore } = require('./lib/nettools');
// CDP functionality
const { createCDPSession, createPageWithTimeout, setRequestInterceptionWithTimeout } = require('./lib/cdp');
// Post-processing cleanup
const { processResults } = require('./lib/post-processing');
const { parseCapture, selectSitesForCapture, matchEntries: matchCaptureEntries, pageUrlForSite } = require('./lib/capture');
// dig/whois confirmation for the capture path, shared with scripts/har-rules.js
const { confirmCaptureDomains } = require('./lib/capture-confirm');
const { useSubDomainsFor, rootDomainForHost } = require('./lib/har');
// One compiler for a config key's regex list, shared with the capture path.
const { compilePatternList, toPatternArray } = require('./lib/pattern-list');
// Colorize various text when used
const { messageColors, formatLogMessage } = require('./lib/colorize');
const TIMEOUT_TAG = messageColors.processing('[TIMEOUT]');
const INTERACTION_TAG = messageColors.processing('[interaction]');
const GHOST_CURSOR_TAG = messageColors.processing('[ghost-cursor]');
const PROXY_TAG = messageColors.processing('[proxy]');
const GREP_RESPONSE_TAG = messageColors.processing('[grep-response]');
const IGNORE_DOMAINS_BY_URL_TAG = messageColors.processing('[ignoreDomainsByUrl]');
const BLOCK_DOMAINS_BY_URL_TAG = messageColors.processing('[blockDomainsByUrl]');
const IGNORE_SIMILAR_IGNORED_DOMAINS_TAG = messageColors.processing('[ignore_similar_ignored_domains]');
const IGNORE_SIMILAR_TAG = messageColors.processing('[ignore_similar]');
const CLEAR_SITEDATA_TAG = messageColors.processing('[clear_sitedata]');
const REALTIME_CLEANUP_TAG = messageColors.processing('[realtime_cleanup]');
const VPN_TAG = messageColors.processing('[vpn]');
const ADBLOCK_TAG = messageColors.processing('[adblock]');
const POPUP_TAG = messageColors.processing('[popup]');
// Precomputed colored '[SmartCache]' subsystem prefix — paired with the
// same constant in lib/smart-cache.js so debug lines from both files
// produce consistently colored output. formatLogMessage only colors the
// [severity] tag; this constant colors the subsystem prefix.
const SMART_CACHE_TAG = messageColors.processing('[SmartCache]');
// Precomputed colored '[CONCURRENCY]' subsystem prefix for batch-throughput
// log lines (start/completed). Same cyan as the other monitoring tags.
const CONCURRENCY_TAG = messageColors.processing('[CONCURRENCY]');
// Enhanced mouse interaction and page simulation
const { performPageInteraction, createInteractionConfig, computeInteractionCeilingMs, performContentClicks, humanLikeMouseMove, performTargetedClicks } = require('./lib/interaction');
// Optional ghost-cursor support for advanced Bezier-based mouse movements
const { createGhostCursor, ghostMove, ghostClick, ghostRandomMove, resolveGhostCursorConfig } = require('./lib/ghost-cursor');
// Domain detection cache for performance optimization
const { createSmartCache } = require('./lib/smart-cache'); // Smart cache system
const { clearPersistentCache } = require('./lib/smart-cache');
const { needsProxy, getProxyArgs, applyProxyAuth, getProxyInfo, getProxyIdentity, testProxy, prepareSocksRelays, closeAllSocksRelays, getSocksRelayStats, describeProxyFailureCause } = require('./lib/proxy');

// How many times the per-batch proxy pre-flight may dial before the batch is
// skipped. One sample used to decide for every URL in the batch: measured on a
// real admiral pass, a single stalled connect shed 9 URLs in 6 seconds while
// the same upstream dialled in 0.20s before and after it, and the relay's own
// counters recorded zero failures for that run. Only a TRANSIENT failure is
// retried (lib/proxy.js decides which), so a genuinely dead proxy is still
// skipped at the first refusal rather than three timeouts later.
const PROXY_PREFLIGHT_ATTEMPTS = 3;

// Which failures deserve a second attempt at the END of a scan. The test is
// deliberately narrow: these are the failures where the URL never got a fair
// attempt at all -- the batch was shed before launching a browser, or the batch
// hung and the URL was still in flight when the browser was restarted under it.
// A dead domain, a Cloudflare skip or a navigation timeout is the SITE being
// itself, and re-running those would add their full delay budget per URL for
// the same answer. Measured on a real admiral pass: this selects the 9 URLs a
// shed batch lost and the 3 a hung batch lost, and nothing else of 55.
function isRetryableFailure(error) {
  if (!error || typeof error !== 'string') return false;
  return error === 'Batch timeout' ||
    error.startsWith('Proxy unreachable') ||
    error.includes('ERR_SOCKS_') ||
    error.includes('ERR_PROXY_');
}

// Dry run functionality
const { initializeDryRunCollections, addDryRunMatch, processDryRunResults, writeDryRunOutput } = require('./lib/dry-run');
// Enhanced site data clearing functionality
const { clearSiteData } = require('./lib/clear_sitedata');
// Pre-load cookie seeding (per-site `cookies` config)
const { applySiteCookies, removeCookies } = require('./lib/cookies');
const { applySiteStorage, removeStorage } = require('./lib/storage');
// Referrer header generation
const { getReferrerForUrl, validateReferrerConfig, validateReferrerDisable } = require('./lib/referrer');
// Adblock rules parser
const adblockJs = require('./lib/adblock');
const adblockRust = require('./lib/adblock-rust');
// WireGuard VPN
const { connectForSite: wgConnect, disconnectForSite: wgDisconnect, disconnectAll: wgDisconnectAll, validateVpnConfig, normalizeVpnConfig } = require('./lib/wireguard_vpn');
// OpenVPN
const { connectForSite: ovpnConnect, disconnectForSite: ovpnDisconnect, disconnectAll: ovpnDisconnectAll, validateOvpnConfig, normalizeOvpnConfig } = require('./lib/openvpn_vpn');
 

// Fast setTimeout helper for Puppeteer 22.x compatibility
// Uses standard Promise constructor for better performance than node:timers/promises
function fastTimeout(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

// --- Configuration Constants ---
const TIMEOUTS = Object.freeze({
  DEFAULT_PAGE: 35000,                // Standard page load timeout (35s)
  DEFAULT_NAVIGATION: 25000,          // Navigation operation timeout
  DEFAULT_NAVIGATION_REDUCED: 20000,  // Reduced timeout for faster failures
  DEFAULT_PAGE_REDUCED: 15000,        // Faster page timeout for quick failures
  FRAME_LOAD_WAIT: 2000,              // Wait time for iframes to load 
  DEFAULT_DELAY: 6000,                // Default delay: after page load
  NETWORK_IDLE: 2000,                 // Network idle detection time
  NETWORK_IDLE_MAX: 10000,            // Maximum network idle wait time
  FAST_SITE_THRESHOLD: 15000,         // Threshold for "fast site" optimizations
  EMERGENCY_RESTART_DELAY: 2000,      // Delay after emergency browser restart
  BROWSER_STABILIZE_DELAY: 1000,      // Browser stabilization after restart
  CURL_HANDLER_DELAY: 3000,           // Wait for async curl operations
  NETTOOLS_DRAIN_TIMEOUT: 3000,       // Hard cap for awaiting in-flight nettools (dig/whois) handlers before snapshot. Drains immediately if all complete; bounded so a hung dig can't block exit. Mirrors CURL_HANDLER_DELAY's role for curl/searchstring.
  PROTOCOL_TIMEOUT: 180000,           // Chrome DevTools Protocol timeout
  REDIRECT_JS_TIMEOUT: 5000           // JavaScript redirect detection timeout
});

const CACHE_LIMITS = Object.freeze({
  DISK_CACHE_SIZE: 1, // Effectively disabled — forcereload clears cache between loads
  MEDIA_CACHE_SIZE: 1, // Effectively disabled — no media caching needed for scanning
  DEFAULT_CACHE_PATH: '.cache',
  DEFAULT_MAX_SIZE: 5000
});

const CONCURRENCY_LIMITS = Object.freeze({
  MIN: 1,
  MAX: 50,
  DEFAULT: 6,
  HIGH_CONCURRENCY_THRESHOLD: 12  // Auto-enable aggressive caching above this
});

// V8 Optimization: Use Map for user agent lookups instead of object
// User-Agent strings come from the single source of truth in lib/fingerprint
// (USER_AGENT_COLLECTIONS, imported above) — the same map page.setUserAgent
// applies to the browser. The previous local duplicate had silently drifted
// (Chrome 146 vs the browser's 148, Firefox 148 vs 151, Safari 18.6 vs 19.5),
// so curl content-fetches advertised a different browser than the page did.
// Keep using the imported map directly so the two can never diverge again.

const REALTIME_CLEANUP_THRESHOLD = 8; // Default pages to keep for realtime cleanup
const REALTIME_CLEANUP_BUFFER_MS = 25000; // Buffer added after site delay before realtime window cleanup

/**
 * Detects the installed Puppeteer version dynamically
 * @returns {Object} Version info and compatibility settings
 */
function detectPuppeteerVersion() {
  try {
    const puppeteer = usePuppeteerCore ? require('puppeteer-core') : require('puppeteer');
    let versionString = null;
 
    // Try multiple methods to get version
    if (puppeteer.version) {
      versionString = puppeteer.version;
    } else if (puppeteer._version) {
      versionString = puppeteer._version;
    } else {
      // Fallback: try to get from Browser.version() after launch
      return { majorVersion: 22, useShellMode: true, detected: false };
    }
    
    const majorVersion = parseInt(versionString.split('.')[0]);
    const useShellMode = majorVersion >= 22;
    
    return {
      version: versionString,
      majorVersion,
      useShellMode,
      detected: true
    };
  } catch (err) {
    if (forceDebug) {
      console.log(formatLogMessage('debug', `Could not detect Puppeteer version: ${err.message}`));
    }
    // Safe fallback - assume newer version
    return { majorVersion: 22, useShellMode: true, detected: false };
  }
}

// Enhanced redirect handling
const { navigateWithRedirectHandling, handleRedirectTimeout } = require('./lib/redirect');
// Ensure web browser is working correctly
// purgeStaleTrackers removed from import: browserhealth's pageCreationTracker
// and pageUsageTracker are now WeakMaps, so GC reclaims dead-page entries
// automatically — manual purging is no longer needed.
const { monitorBrowserHealth, isQuicklyResponsive, performGroupWindowCleanup, performRealtimeWindowCleanup, trackPageForRealtime, updatePageUsage, untrackPage, cleanupPageBeforeReload } = require('./lib/browserhealth');

// --- Script Configuration & Constants --- 
const VERSION = '2.0.33'; // Script version

// get startTime
const startTime = Date.now();

// Every unique subdomain matched across the whole scan, for the end-of-scan
// "unique domains cached" debug line — its only consumer. Filled only when
// --debug is on (see addMatchedDomain), so a normal run doesn't pay a Set
// insert per matched domain for a number nobody will ask for. Cross-URL dedup
// is handled elsewhere (nettools' processed-domain sets, smart-cache and the
// per-URL local set), so nothing reads this set's membership — only its size.
const detectedDomains = new Set();

// Smart cache will be initialized after config is loaded
let smartCache = null;

// --- Command-Line Argument Parsing ---
const args = process.argv.slice(2);

if (args.length === 0) {
  args.push('--help');
}

// --- Positional config file support ---
// `node nwss.js myconfig.json` must load myconfig.json. This wiring used to
// live inside the .nwssconfig block below, so without that optional file the
// positional path was ignored and the scan silently ran against config.json --
// the wrong sites, with no warning. It belongs here, where it always runs.
{
  const customJsonIdx = args.findIndex(arg => arg === '--custom-json');
  if (customJsonIdx === -1) {
    const positionalJson = args.find(a => a.endsWith('.json') && !a.startsWith('--'));
    if (positionalJson) {
      args.push('--custom-json', positionalJson);
      process.argv.push('--custom-json', positionalJson);
    }
  }
}

// --- .nwssconfig support: inject per-config settings into args ---
const NWSSCONFIG_PATH = path.join(__dirname, '.nwssconfig');
if (fs.existsSync(NWSSCONFIG_PATH)) {
  try {
    const nwssConfig = JSON.parse(fs.readFileSync(NWSSCONFIG_PATH, 'utf-8'));
    // Find which config file is being used (--custom-json <file> or positional .json arg)
    // --custom-json is guaranteed present by now for a positional config too,
    // so this no longer needs its own positional lookup.
    const customJsonIdx = args.findIndex(arg => arg === '--custom-json');
    const configFilename = (customJsonIdx !== -1 && args[customJsonIdx + 1])
      ? args[customJsonIdx + 1]
      : null;

    if (configFilename && nwssConfig.configs && nwssConfig.configs[configFilename]) {
      const settings = nwssConfig.configs[configFilename];
      // Snapshot the CLI args BEFORE the loop below starts pushing onto
      // `args` — the checks must test what the user actually typed. Kept as
      // an array: the old join(' ') + split(/\s+/) round-trip fragmented any
      // arg containing whitespace (e.g. --eval-on-doc "a --debug b") into
      // tokens that could spuriously match a flag.
      const originalTokens = args.slice();

      // Map settings keys to CLI flags — only inject if not already in args
      const settingsMap = {
        output: ['-o', '--output'],
        max_concurrent: ['--max-concurrent'],
        cleanup_interval: ['--cleanup-interval'],
        resource_cleanup_interval: ['--cleanup-interval'],
        dns: ['--dns'],
        dig_max_concurrent: ['--dig-max-concurrent'],
        dig_retry_failed: ['--dig-retry-failed'],
        dig_retry_backoff: ['--dig-retry-backoff'],
        dnsignore_auto: ['--dnsignore-auto'],
        dns_cache: ['--dns-cache'],
        doh_disable: ['--doh-disable'],
        cache_requests: ['--cache-requests'],
        dumpurls: ['--dumpurls'],
        remove_tempfiles: ['--remove-tempfiles'],
        color: ['--color'],
        remove_dupes: ['--remove-dupes', '--remove-dubes'],
        'remove-dupes': ['--remove-dupes', '--remove-dubes'],
        'remove-dubes': ['--remove-dupes', '--remove-dubes'],
        compress_logs: ['--compress-logs'],
        debug: ['--debug'],
        silent: ['--silent'],
        headful: ['--headful'],
        keep_open: ['--keep-open'],
        dry_run: ['--dry-run'],
        titles: ['--titles'],
        sub_domains: ['--sub-domains'],
        no_interact: ['--no-interact'],
        show_dead_domains: ['--show-dead-domains'],
        ghost_cursor: ['--ghost-cursor'],
        plain: ['--plain'],
        cdp: ['--cdp'],
        dnsmasq: ['--dnsmasq'],
        dnsmasq_old: ['--dnsmasq-old'],
        unbound: ['--unbound'],
        privoxy: ['--privoxy'],
        pihole: ['--pihole'],
        adblock_rules: ['--adblock-rules'],
        no_dns_precheck: ['--no-dns-precheck'],
        allow_fullscreen: ['--allow-fullscreen'],
        load_extension: ['--load-extension'],
        eval_on_doc: ['--eval-on-doc'],
        use_puppeteer_core: ['--use-puppeteer-core'],
        use_cloak: ['--use-cloak'],
        ignore_cache: ['--ignore-cache'],
        clear_cache: ['--clear-cache'],
        block_ads: ['--block-ads'],
        compare: ['--compare'],
        localhost: ['--localhost'],
        append: ['--append']
      };

      for (const [key, flags] of Object.entries(settingsMap)) {
        // Support both underscore and hyphen variants (e.g. dns_cache or dns-cache)
        const value = settings[key] !== undefined ? settings[key]
          : settings[key.replace(/_/g, '-')] !== undefined ? settings[key.replace(/_/g, '-')]
          : settings[key.replace(/-/g, '_')] !== undefined ? settings[key.replace(/-/g, '_')]
          : undefined;
        if (value === undefined) continue;
        // Skip if any variant of the flag is already in CLI args. Exact-token
        // match: `args.join(' ').includes('--dns')` also matched inside
        // `--dns-cache`, so a config's `dns` was silently dropped whenever
        // `--dns-cache` was on the CLI. `--flag=value` counts as present too
        // (--localhost and --block-ads accept that form) so a config value
        // isn't appended as a duplicate that the arg parser then ignores.
        if (flags.some(f => originalTokens.some(t => t === f || t.startsWith(f + '=')))) continue;

        if (typeof value === 'boolean') {
          if (value) args.push(flags[flags.length - 1]);
        } else if (typeof value === 'string' || typeof value === 'number') {
          args.push(flags[flags.length - 1], String(value));
        }
      }
    }
  } catch (e) {
    console.error(`Warning: Failed to parse .nwssconfig: ${e.message}`);
  }
}

const headfulMode = args.includes('--headful');
// Sites (esp. video/streaming) call element.requestFullscreen() on load or
// click. In --headful that hijacks the real Chrome window into true
// fullscreen, forcing a manual ESC. Neutralize the Fullscreen API by
// default so it can't. Harmless in headless (no screen — the API is
// already inert there), so default-on keeps headful consistent with the
// primary headless path. --allow-fullscreen restores native behavior.
const allowFullscreen = args.includes('--allow-fullscreen');
const SOURCES_FOLDER = 'sources';

const captureIndex = args.findIndex(a => a === '--har' || a === '--capture');
const captureFile = captureIndex !== -1 && args[captureIndex + 1] && !args[captureIndex + 1].startsWith('--')
  ? args[captureIndex + 1] : null;
if (captureIndex !== -1 && !captureFile) {
  console.error('--har needs a file: --har <capture.har|netlog.json|ff.log.moz_log>');
  process.exit(1);
}
const captureSiteIndex = args.indexOf('--site');
const captureSiteSel = captureSiteIndex !== -1 && args[captureSiteIndex + 1] && !args[captureSiteIndex + 1].startsWith('--')
  ? args[captureSiteIndex + 1] : null;

let outputFile = null;
const outputIndex = args.findIndex(arg => arg === '--output' || arg === '-o');
if (outputIndex !== -1 && args[outputIndex + 1]) {
  outputFile = args[outputIndex + 1];
}

const appendMode = args.includes('--append');

let compareFile = null;
const compareIndex = args.findIndex(arg => arg === '--compare');
if (compareIndex !== -1 && args[compareIndex + 1]) {
  compareFile = args[compareIndex + 1];
}


const forceDebug = args.includes('--debug');
const silentMode = args.includes('--silent');
const showTitles = args.includes('--titles');
const dumpUrls = args.includes('--dumpurls');
const subDomainsMode = args.includes('--sub-domains');
// Parse --localhost with optional IP address
let localhostIP = null;
const localhostIndex = args.findIndex(arg => arg.startsWith('--localhost'));
if (localhostIndex !== -1) {
  localhostIP = args[localhostIndex].includes('=') ? args[localhostIndex].split('=')[1] : '127.0.0.1';
}
const keepBrowserOpen = args.includes('--keep-open');
const loadExtensionPaths = [];
args.forEach((arg, idx) => {
  if (arg === '--load-extension' && args[idx + 1] && !args[idx + 1].startsWith('--')) {
    loadExtensionPaths.push(path.resolve(args[idx + 1]));
  }
});
const disableInteract = args.includes('--no-interact');
const globalGhostCursor = args.includes('--ghost-cursor');
const plainOutput = args.includes('--plain');
const enableCDP = args.includes('--cdp');
// These six are reassigned to false by the incompatible-flag validation
// blocks below (e.g. --dnsmasq + --unbound), so they must be `let` — as
// `const` that fallback threw "Assignment to constant variable" the moment
// two conflicting output modes were combined.
let dnsmasqMode = args.includes('--dnsmasq');
let dnsmasqOldMode = args.includes('--dnsmasq-old');
let unboundMode = args.includes('--unbound');
const removeDupes = args.includes('--remove-dupes') || args.includes('--remove-dubes');
let privoxyMode = args.includes('--privoxy');
let piholeMode = args.includes('--pihole');
const globalEvalOnDoc = args.includes('--eval-on-doc'); // For Fetch/XHR interception
const dryRunMode = args.includes('--dry-run');
const compressLogs = args.includes('--compress-logs');
const removeTempFiles = args.includes('--remove-tempfiles');
const validateConfig = args.includes('--validate-config');
let validateRules = args.includes('--validate-rules');
const testValidation = args.includes('--test-validation');
let cleanRules = args.includes('--clean-rules');
const clearCache = args.includes('--clear-cache');
const ignoreCache = args.includes('--ignore-cache');
const cacheRequests = args.includes('--cache-requests');
const dnsCacheMode = args.includes('--dns-cache');
if (dnsCacheMode) enableDiskCache();

// DNS pre-check before page.goto() — default-on, --no-dns-precheck disables.
// Filters NXDOMAIN / unresolvable hostnames in <100ms before paying the
// ~5-15s Puppeteer + Cloudflare detection round-trip on each.
const dnsPrecheckEnabled = !args.includes('--no-dns-precheck');
// 4s (was 2s): under a concurrent scan the c-ares UDP burst against the pinned
// resolvers can take >2s to answer — a tight timeout false-counted those as
// resolver errors and tripped the circuit breaker. A clean NXDOMAIN still
// returns fast (the resolver answers immediately), so the higher ceiling only
// costs time when the resolver is genuinely slow — exactly when we want to wait
// rather than false-fail. Paired with the resolver's concurrency cap below.
const dnsPrecheckTimeoutMs = 4000;

// --show-dead-domains: collect hostnames that are definitively DEAD (do not
// exist / unreachable) and print them at the end of the scan so they can be
// pruned. Only hard signals count — NXDOMAIN/ENODATA from the pre-check and
// ERR_NAME_NOT_RESOLVED / ERR_ADDRESS_UNREACHABLE from navigation. Transient
// failures (403/429 blocks, timeouts, Cloudflare challenges) mean the domain is
// ALIVE and are deliberately excluded. host -> reason (first seen).
const showDeadDomains = args.includes('--show-dead-domains');
const _deadDomains = new Map();
// Twin of _deadDomains keyed by CONNECTION MODE as well as host, and the only
// one the pre-check skip consults. _deadDomains stays host-keyed because it
// backs the --show-dead-domains REPORT, where one line per host is what you
// want. The skip cannot share it: a host reached both through a proxy and
// directly in one scan (which this repo's own configs do, deliberately -- the
// direct clone of a proxied site exists to recover the URLs the proxy cannot
// tunnel) would otherwise have its direct attempt skipped on the strength of
// the PROXIED attempt failing, never trying the connection that works. Keyed
// `${mode}\n${host}`, mode being the proxy identity ('' for direct), so each
// mode only ever skips on evidence it gathered itself.
const _deadByMode = new Map();
function recordDeadDomain(urlOrHost, reason, mode = '') {
  // Populate unconditionally — the pre-check skip reads _deadByMode to drop
  // repeat URLs on a host already proven dead this run IN THIS MODE, which must
  // work whether or not --show-dead-domains is set. The end-of-scan REPORT is separately
  // gated on showDeadDomains, so the flag still controls output, not recording.
  if (!urlOrHost) return;
  let host = urlOrHost;
  try { host = new URL(urlOrHost).hostname; } catch { /* already a bare host */ }
  if (!host) return;
  if (!_deadDomains.has(host)) _deadDomains.set(host, reason);
  const modeKey = `${mode}\n${host}`;
  if (!_deadByMode.has(modeKey)) _deadByMode.set(modeKey, reason);
}

// Per-scan cache of negative DNS lookups. OS resolvers don't always cache
// NXDOMAIN responses, and a scan can hit the same dead hostname many times
// (different URL paths on the same site). Positive results are left to the
// OS cache; failure-cache avoids repeated lookup latency for known-dead hosts.
// FIFO eviction at DNS_NEGATIVE_CACHE_MAX so pathological scans (thousands
// of unique dead hosts) can't grow the cache unboundedly. Same pattern as
// the rest of the codebase's in-memory caches.
const dnsNegativeCache = new Map(); // hostname -> { error, timestamp }
const DNS_NEGATIVE_CACHE_MAX = 1000;
// The negative cache holds ONLY definitive non-existence (NXDOMAIN/ENODATA) —
// resolver errors fail open and never enter it (see the pre-check catch), so
// persisting it can't silently drop a live host. Opt-in via --dns-cache: dead
// hosts are remembered for DNS_NEGATIVE_PERSIST_TTL_MS and reloaded next run;
// otherwise it's a 5-min in-memory-only cache. The persist TTL is deliberately
// shorter than the dig/whois positive cache (dig 20h / whois 36h): a domain that doesn't exist
// now MAY get registered, and this is a domain-hunting scanner, so the dead
// ones are re-checked twice a day rather than trusted for ~a day.
const DNS_NEGATIVE_PERSIST_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const DNS_NEGATIVE_CACHE_TTL_MS = dnsCacheMode ? DNS_NEGATIVE_PERSIST_TTL_MS : 5 * 60 * 1000;
const DNS_NEGATIVE_CACHE_FILE = path.join(__dirname, '.dnsnegcache');
if (dnsCacheMode) {
  // Reuse the dig/whois caches' generic load/save (atomic write, TTL + size
  // bounded). The 'exit' flush is synchronous (writeFileSync) so it fires on
  // any exit path, mirroring nettools' dig/whois flush.
  loadDiskCache(DNS_NEGATIVE_CACHE_FILE, dnsNegativeCache, DNS_NEGATIVE_CACHE_TTL_MS, DNS_NEGATIVE_CACHE_MAX);
  process.on('exit', () => saveDiskCache(DNS_NEGATIVE_CACHE_FILE, dnsNegativeCache, DNS_NEGATIVE_CACHE_TTL_MS, DNS_NEGATIVE_CACHE_MAX));
}
// Load the user-maintained .dnsignore (domains to skip dig confirmation on).
// Independent of --dns-cache; no-op when the file is absent.
{
  const dnsIgnoreCount = loadDnsIgnore();
  // forceDebug, not just !silentMode: the line is tagged [debug] and is a
  // parse summary, so an ordinary run printed exactly one debug-tagged line
  // among none — and the half that shows the list working (`[dig] Skipping X
  // — matched .dnsignore`) was already behind --debug, so the announcement
  // was followed by nothing. The run total now goes in the DNS summary below,
  // which prints without --debug.
  if (dnsIgnoreCount > 0 && forceDebug && !silentMode) {
    console.log(formatLogMessage('debug', `[dnsignore] Loaded ${dnsIgnoreCount} domain(s) to skip dig confirmation on`));
  }
}
// --dnsignore-auto: after the run, auto-append newly-detected dead domains
// (SERVFAIL/REFUSED only — never timeout) to .dnsignore, deduped.
const dnsIgnoreAuto = args.includes('--dnsignore-auto');
let dnsPrecheckSkips = 0;          // URLs skipped because hostname is NXDOMAIN-cached
let dnsPositiveSkips = 0;          // URLs skipped because dig/whois cache proves resolution
const dnsPositiveSkippedHosts = new Set(); // unique hostnames that triggered the positive skip path
// DNS pre-check resolver (rotation + resolution logic lives in lib/dns.js).
// `--dns <ip[,ip...]>` (or a `dns` setting in .nwssconfig, mapped to the same
// flag) pins/rotates an explicit resolver list; otherwise the resolv.conf
// nameservers are rotated. Rotation spreads the c-ares burst so one server
// (e.g. a flaky ISP resolver) doesn't absorb every query and answer REFUSED.
const dnsServerIndex = args.findIndex(arg => arg === '--dns');
const dnsServersOverride = (dnsServerIndex !== -1 && args[dnsServerIndex + 1])
  ? parseDnsServers(args[dnsServerIndex + 1])
  : [];
const dnsResolver = createRotatingResolver({ servers: dnsServersOverride, forceDebug });
// Route nettools' dig through the same --dns resolvers (dig otherwise uses the
// system /etc/resolv.conf, which on a flaky setup times out and silently drops
// dig-gated domains). Only when --dns is explicitly set.
if (dnsServersOverride.length > 0) setDigResolvers(dnsServersOverride);
// Cap concurrent `dig` subprocesses so a high --max-concurrent doesn't burst
// that many simultaneous lookups at the same resolvers (rate-limit drops, rough
// on WSL2 UDP-through-NAT). Only genuine cache-miss lookups contend for a slot.
// dig_max_concurrent (default 6); 0/negative = uncapped.
const digMaxConcurrentIndex = args.findIndex(arg => arg === '--dig-max-concurrent');
if (digMaxConcurrentIndex !== -1 && args[digMaxConcurrentIndex + 1]) {
  const dmc = parseInt(args[digMaxConcurrentIndex + 1], 10);
  if (Number.isFinite(dmc)) setDigConcurrency(dmc);
  else console.warn(`⚠ Invalid --dig-max-concurrent value: ${args[digMaxConcurrentIndex + 1]}. Using default: 6.`);
}
// Opt-in extra dig retries on total failure (bursty flaky resolvers). Accepts a
// count of extra TCP attempts; the bare flag (or `dig_retry_failed: true` in
// .nwssconfig, which injects the flag with no value) defaults to 2.
let digExtraRetryCount = 0; // remembered so the nettools drain + per-URL budget can make room for the extra retry latency
const digRetryFailedIndex = args.findIndex(arg => arg === '--dig-retry-failed');
if (digRetryFailedIndex !== -1) {
  const next = args[digRetryFailedIndex + 1];
  const n = /^\d+$/.test(next || '') ? parseInt(next, 10) : 2;
  digExtraRetryCount = Math.min(Math.max(n, 0), 5); // mirror setDigExtraRetries' cap
  setDigExtraRetries(n);
}
// Backoff between extra retries (dig_retry_backoff) — widen to outlast longer
// resolver bursts. Default 3s; capped 60s. Only meaningful with dig_retry_failed.
let digRetryBackoffMs = 3000;
const digRetryBackoffIndex = args.findIndex(arg => arg === '--dig-retry-backoff');
if (digRetryBackoffIndex !== -1 && args[digRetryBackoffIndex + 1]) {
  const b = parseInt(args[digRetryBackoffIndex + 1], 10);
  if (Number.isFinite(b) && b >= 0) { digRetryBackoffMs = Math.min(b, 60000); setDigRetryBackoff(b); }
  else console.warn(`⚠ Invalid --dig-retry-backoff value: ${args[digRetryBackoffIndex + 1]}. Using default: 3000ms.`);
}
// Each extra retry adds ~its backoff + up to an 8s TCP attempt (+1s margin), so
// budget scales with the configured backoff — a late-firing dig's retries must
// finish before the end-of-URL drain snapshots matchedDomains, and the per-URL
// timeout must leave room for that drain. Zero when the feature is off.
const DIG_RETRY_OVERHEAD_MS = digExtraRetryCount * (digRetryBackoffMs + 9000);
// Pin Chrome's NAVIGATION resolver to the same providers via DoH. Chrome
// ignores --dns for page loads and reads /etc/resolv.conf directly, so a broken
// system resolver (e.g. one returning REFUSED) can ERR_NAME_NOT_RESOLVED a
// domain the pre-check already resolved. Mapping --dns to the matching DoH
// endpoint makes navigation use the pinned provider instead of resolv.conf.
// 'automatic' mode (not 'secure') so Chrome still falls back to system DNS if
// DoH is unreachable rather than failing the whole batch. Empty templates when
// --dns is absent or maps to no known DoH provider — Chrome keeps system DNS.
//
// Applied ONLY to direct connections (see createBrowser): when a proxy or VPN
// is active, the exit/tunnel does the resolution (remote DNS / pushed DNS), so
// pinning local DoH would be redundant and could resolve geo-split domains to
// the wrong region. In those modes Chrome defers to the proxy/VPN as before.
// --doh-disable (default false) opts out of the Chrome DoH pinning entirely —
// navigation falls back to system resolv.conf even when --dns maps to a known
// provider. The pre-check and dig still honor --dns. Use it if DoH adds
// unwanted latency, is blocked on the network, or you specifically want Chrome
// to resolve via the system path.
const dohDisabled = args.includes('--doh-disable');
const chromeDoh = dnsServersOverride.length > 0
  ? dohTemplatesForResolvers(dnsServersOverride)
  : { templates: '', mapped: [], unmapped: [] };
// anyVpnConfigured / anyWireguardConfigured and the DoH startup log live
// inside the main IIFE below:
// `sites` is destructured from the config later in module load, so referencing
// it at this point in top-level evaluation would TDZ-throw.
// Circuit breaker: if resolver errors dominate, suspend the pre-check for a
// cooldown so a refusal storm doesn't keep hammering a broken resolver (sites
// still load — a suspended pre-check just proceeds to navigation).
const dnsBreaker = createDnsCircuitBreaker({ forceDebug });
if (dnsResolver.pinned && !silentMode) {
  const how = dnsResolver.servers.length === 1 ? 'pinned to' : 'rotating';
  console.log(formatLogMessage('info', `DNS pre-check ${how} ${dnsResolver.servers.join(', ')}`));
} else if (forceDebug && dnsResolver.rotates) {
  console.log(formatLogMessage('debug', `DNS pre-check rotating ${dnsResolver.servers.length} resolv.conf nameservers: ${dnsResolver.servers.join(', ')}`));
}

// Idle-hang watchdog registry: in-flight main pages, iterable (the
// browserhealth page trackers are WeakMaps and can't be scanned). Registered
// when a task starts navigating, removed on completion. The hang check probes
// these ONLY while global progress is stalled and force-closes any page that is
// unresponsive across consecutive probes — recovering a single hung URL in ~the
// hang-check window instead of waiting out its full per-URL ceiling (which is
// the backstop). Acting only during a stall + requiring unresponsiveness avoids
// killing a page that's merely slow (a page in a config delay is idle but
// RESPONDS to a trivial evaluate; a hung one does not). Entries self-heal via
// isClosed() so timeout/error paths that skip the normal close can't leak.
const _inFlightPages = new Map(); // page -> { url, unresponsiveStrikes }
const PAGE_HANG_PROBE_TIMEOUT_MS = 2000;   // liveness-probe (page.evaluate) cap; no response within this = hung
const PAGE_HANG_PROBE_INTERVAL_MS = 15000; // how often to probe in-flight pages while the scan is stalled
const PAGE_HANG_STRIKES_TO_KILL = 2;       // consecutive HUNG probes before force-close (~30s recovery at the 15s interval)

function dnsNegativeCacheSet(hostname, error) {
  if (dnsNegativeCache.size >= DNS_NEGATIVE_CACHE_MAX) {
    dnsNegativeCache.delete(dnsNegativeCache.keys().next().value);
  }
  dnsNegativeCache.set(hostname, { error, timestamp: Date.now() });
}

let validateRulesFile = null;
const validateRulesIndex = args.findIndex(arg => arg === '--validate-rules');
if (validateRulesIndex !== -1 && args[validateRulesIndex + 1] && !args[validateRulesIndex + 1].startsWith('--')) {
  validateRulesFile = args[validateRulesIndex + 1];
  validateRules = true; // Override the boolean if file specified
}

let cleanRulesFile = null;
const cleanRulesIndex = args.findIndex(arg => arg === '--clean-rules');
if (cleanRulesIndex !== -1 && args[cleanRulesIndex + 1] && !args[cleanRulesIndex + 1].startsWith('--')) {
  cleanRulesFile = args[cleanRulesIndex + 1];
  cleanRules = true; // Override the boolean if file specified
}

let maxConcurrentSites = null;
const maxConcurrentIndex = args.findIndex(arg => arg === '--max-concurrent');
if (maxConcurrentIndex !== -1 && args[maxConcurrentIndex + 1]) {
  maxConcurrentSites = parseInt(args[maxConcurrentIndex + 1]);
}

let cleanupInterval = null;
const cleanupIntervalIndex = args.findIndex(arg => arg === '--cleanup-interval');
if (cleanupIntervalIndex !== -1 && args[cleanupIntervalIndex + 1]) {
  cleanupInterval = parseInt(args[cleanupIntervalIndex + 1]);
}

const enableColors = args.includes('--color') || args.includes('--colour');
let adblockRulesMode = args.includes('--adblock-rules');

// Adblock variables (request blocking)
let adblockEnabled = false;
let adblockMatcher = null;
let adblockStats = { blocked: 0, allowed: 0 };
// Filter lists from --block-ads, kept at module scope so the popup $popup-signal
// matcher can be built from them later (the flag-parse block that reads them is
// long gone by the time a site with capture_popups is processed).
let adblockRulesFiles = [];
// $popup signal (opt-in, capture_popups sites only). Built lazily on the first
// such site because it re-reads the filter lists: 30ms for easylist, wasted on
// the vast majority of scans that never open a popup. null = not built yet.
let popupSignalMatcher = null;
let popupSignalBuildFailed = false;
let popupSignalNoListsWarned = false;
let popupSignalErrorWarned = false;
// pattern -> hit count, reported at scan end. Mirrors _blockedPatternHits.
const _popupSignalHits = new Map();

// Cloudflare scan-wide stats. errorPages counts URLs where the returned page
// was a Cloudflare-served 5xx origin error (522/523/etc.) — no bypass
// possible, useful signal for diagnosing dead-origin scans. Named distinct
// from the local cloudflareStats = getCacheStats() in the debug stats block.
let cloudflareScanStats = { errorPages: 0 };

// Validate --adblock-rules usage - ignore if used incorrectly instead of erroring
if (adblockRulesMode) {
  if (!outputFile) {
    if (forceDebug) console.log(formatLogMessage('debug', `--adblock-rules ignored: requires --output (-o) to specify an output file`));
    adblockRulesMode = false;
  } else if (localhostIP || plainOutput || dnsmasqMode || dnsmasqOldMode || unboundMode || privoxyMode || piholeMode) {
    if (forceDebug) console.log(formatLogMessage('debug', `--adblock-rules ignored: incompatible with localhost/plain output modes`));
    adblockRulesMode = false;
  }
}

// Validate --dnsmasq usage
if (dnsmasqMode) {
  if (localhostIP || plainOutput || adblockRulesMode || dnsmasqOldMode || unboundMode || privoxyMode || piholeMode) {
    if (forceDebug) console.log(formatLogMessage('debug', `--dnsmasq-old ignored: incompatible with localhost/plain/adblock-rules/dnsmasq output modes`));
    dnsmasqMode = false;
  }
}

// Validate --dnsmasq-old usage
if (dnsmasqOldMode) {
  if (localhostIP || plainOutput || adblockRulesMode || dnsmasqMode || unboundMode || privoxyMode || piholeMode) {
    if (forceDebug) console.log(formatLogMessage('debug', `--dnsmasq-old ignored: incompatible with localhost/plain/adblock-rules/dnsmasq output modes`));
    dnsmasqOldMode = false;
  }
}

// Validate --unbound usage
if (unboundMode) {
  if (localhostIP || plainOutput || adblockRulesMode || dnsmasqMode || dnsmasqOldMode || privoxyMode || piholeMode) {
    if (forceDebug) console.log(formatLogMessage('debug', `--unbound ignored: incompatible with localhost/plain/adblock-rules/dnsmasq output modes`));
    unboundMode = false;
  }
}

// Validate --privoxy usage
if (privoxyMode) {
  if (localhostIP || plainOutput || adblockRulesMode || dnsmasqMode || dnsmasqOldMode || unboundMode || piholeMode) {
    if (forceDebug) console.log(formatLogMessage('debug', `--privoxy ignored: incompatible with localhost/plain/adblock-rules/dnsmasq/unbound output modes`));
    privoxyMode = false;
  }
}

// Validate --pihole usage
if (piholeMode) {
  if (localhostIP || plainOutput || adblockRulesMode || dnsmasqMode || dnsmasqOldMode || unboundMode || privoxyMode) {
    if (forceDebug) console.log(formatLogMessage('debug', `--pihole ignored: incompatible with localhost/plain/adblock-rules/dnsmasq/unbound/privoxy output modes`));
    piholeMode = false;
  }
}

// Validate --compress-logs usage
if (compressLogs && !dumpUrls) {
  console.error(`❌ --compress-logs can only be used with --dumpurls`);
  process.exit(1);
}

// Validate --append usage  
if (appendMode && !outputFile) {
  console.error(`❌ --append requires --output (-o) to specify an output file`);
  process.exit(1);
}

if (appendMode && (compareFile || dryRunMode)) {
  console.error(`❌ --append cannot be used with --compare or --dry-run`);
  process.exit(1);
}

// Validate --dry-run usage
if (dryRunMode) {
  if (compressLogs || compareFile) {
    console.error(`❌ --dry-run cannot be used with --compress-logs or --compare`);
    process.exit(1);
  }
}

// Validate --compare usage
if (compareFile && !outputFile) {
  console.error(`❌ --compare requires --output (-o) to specify an output file`);
  process.exit(1);
}

if (compareFile && !fs.existsSync(compareFile)) {
  console.error(`❌ Compare file not found: ${compareFile}`);
  process.exit(1);
}

if (args.includes('--version')) {
  console.log(`nwss.js version ${VERSION}`);
  process.exit(0);
}

// Handle --clear-cache before config loading (uses default cache path)
if (clearCache && !dryRunMode) {
  clearPersistentCache({
    silent: silentMode,
    forceDebug,
    cachePath: CACHE_LIMITS.DEFAULT_CACHE_PATH // Default path, will be updated after config loads if needed
  });
  
  // Also clear Cloudflare detection cache
  clearDetectionCache();
  if (forceDebug) console.log(formatLogMessage('debug', 'Cleared Cloudflare detection cache'));
}

// Handle validation-only operations before main help
if (testValidation) {
  console.log(`\n${messageColors.processing('Running domain validation tests...')}`);
  const testResult = testDomainValidation();
  if (testResult) {
    console.log(`${messageColors.success('✅ All validation tests passed!')}`);
    process.exit(0);
  } else {
    console.log(`${messageColors.error('❌ Some validation tests failed!')}`);
    process.exit(1);
  }
}

// Note: --validate-config is handled further down, AFTER the config file is
// loaded and `config`/`sites` are populated. Running it here would fail with
// "Cannot access 'config' before initialization" since those are declared
// later in the module.

if (validateRules || validateRulesFile) {
  const filesToValidate = validateRulesFile ? [validateRulesFile] : [outputFile, compareFile].filter(Boolean);
  
  if (filesToValidate.length === 0) {
    console.error('❌ --validate-rules requires either a file argument or --output/--compare files to be specified');
    process.exit(1);
  }
  
  console.log(`\n${messageColors.processing('Validating rule files...')}`);
  let overallValid = true;
  
  for (const file of filesToValidate) {
    console.log(`\n${messageColors.info('Validating:')} ${file}`);
    try {
      const validation = validateRulesetFile(file, { forceDebug, silentMode, maxErrors: 20 });
      
      if (validation.isValid) {
        console.log(`${messageColors.success('✅ Valid:')} ${validation.stats.valid} rules, ${validation.stats.comments} comments`);
        if (validation.duplicates.length > 0) {
          console.log(`${messageColors.warn('⚠ Duplicates:')} ${validation.duplicates.length} duplicate rules found`);
        }
        
        if (Object.keys(validation.stats.formats).length > 0) {
          console.log(`${messageColors.info('Formats:')} ${Object.entries(validation.stats.formats).map(([f, c]) => `${f}(${c})`).join(', ')}`);
        }
      } else {
        console.log(`${messageColors.error('❌ Invalid:')} ${validation.stats.invalid} invalid rules out of ${validation.stats.total} total`);
        overallValid = false;
      }
    } catch (validationErr) {
      console.error(`❌ Failed to validate ${file}: ${validationErr.message}`);
      overallValid = false;
    }
  }
  
  if (overallValid) {
    console.log(`\n${messageColors.success('✅ All rule files are valid!')}`);
    process.exit(0);
  } else {
    console.log(`\n${messageColors.error('❌ Some rule files have validation errors!')}`);
    process.exit(1);
  }
}

// Parse --adblock-engine=<js|rust>. Selects the matcher backend used by
// --block-ads. Default is AUTO: prefer the Rust engine when adblock-rs is
// importable, else the pure-JS one. Resolved lazily in the --block-ads block
// below so a run without --block-ads never pays the native require.
//
// Why prefer rust: measured on easylist.txt (66,100 rules), the JS engine
// costs ~148us for a URL that misses the O(1) domain map -- which is MOST real
// traffic, since ordinary page requests match no rule and fall through ~1,400
// path/script rules linearly -- against ~4us for rust. The result cache hides
// this until URLs are unique (cache-busting params), where throughput drops
// from ~262k to ~6.5k URL/s. The two engines agreed on 4,118/4,118 verdicts
// (3,118 real blocked domains sampled from the list + 1,000 non-matching), so
// this is a speed change, not a behaviour change.
const adblockEngineIndex = args.findIndex(arg => arg.startsWith('--adblock-engine'));
const adblockEngineExplicit = adblockEngineIndex !== -1;
let adblockEngineName = 'auto';
if (adblockEngineIndex !== -1) {
  const engineArg = args[adblockEngineIndex].includes('=')
    ? args[adblockEngineIndex].split('=')[1]
    : args[adblockEngineIndex + 1];
  if (engineArg === 'rust' || engineArg === 'js') {
    adblockEngineName = engineArg;
  } else {
    console.log(`Error: --adblock-engine must be 'js' or 'rust' (got: ${engineArg})`);
    process.exit(1);
  }
}

// Parse --block-ads argument for request-level ad blocking (supports comma-separated lists)
const blockAdsIndex = args.findIndex(arg => arg.startsWith('--block-ads'));
if (blockAdsIndex !== -1) {
  const rulesArg = args[blockAdsIndex].includes('=')
    ? args[blockAdsIndex].split('=')[1]
    : args[blockAdsIndex + 1];

  if (!rulesArg) {
    console.log('Error: No adblock rules file specified');
    process.exit(1);
  }

  const rulesFiles = rulesArg.split(',').map(f => f.trim()).filter(f => f);
  for (const file of rulesFiles) {
    if (!fs.existsSync(file)) {
      console.log(`Error: Adblock rules file not found: ${file}`);
      process.exit(1);
    }
  }

  adblockEnabled = true;
  adblockRulesFiles = rulesFiles;
  // Resolve the AUTO default here rather than at flag-parse time, so a run
  // without --block-ads never attempts the adblock-rs native require.
  if (adblockEngineName === 'auto') {
    adblockEngineName = adblockRust.isAvailable() ? 'rust' : 'js';
    if (forceDebug) {
      // "unavailable" rather than "not installed": isAvailable() is also
      // false for a module that IS present but fails to load (ABI mismatch
      // after a Node upgrade, broken native build), and claiming it is missing
      // would send someone off to reinstall something they already have.
      console.log(formatLogMessage('debug', `${ADBLOCK_TAG} auto-selected '${adblockEngineName}' engine (adblock-rs ${adblockEngineName === 'rust' ? 'available' : 'unavailable'})`));
    }
  }

  const loadMatcher = (engineName) => {
    const engine = engineName === 'rust' ? adblockRust : adblockJs;
    // Only ever assigned the os.tmpdir() path below — never a user file — so the
    // unlink in finally can never touch the caller's own lists.
    let combinedTmpFile = null;
    try {
      if (engine === adblockRust) {
        // Rust wrapper accepts an array directly — no temp file needed.
        return engine.parseAdblockRules(rulesFiles, { enableLogging: forceDebug });
      }
      // JS engine takes a single path; concat to a temp file when multiple lists.
      let rulesFile = rulesFiles[0];
      if (rulesFiles.length > 1) {
        combinedTmpFile = path.join(os.tmpdir(), `nwss-adblock-combined-${Date.now()}.txt`);
        rulesFile = combinedTmpFile;
        const combined = rulesFiles.map(f => fs.readFileSync(f, 'utf-8')).join('\n');
        fs.writeFileSync(rulesFile, combined);
      }
      // parseAdblockRules reads the file synchronously and in full before
      // returning, so the temp copy is safe to remove immediately afterwards.
      return engine.parseAdblockRules(rulesFile, { enableLogging: forceDebug });
    } finally {
      if (combinedTmpFile) {
        try { fs.unlinkSync(combinedTmpFile); } catch { /* best effort — OS reaps tmpdir */ }
      }
    }
  };

  try {
    adblockMatcher = loadMatcher(adblockEngineName);
  } catch (err) {
    // An AUTO-selected rust engine that fails at load must not abort the scan —
    // it was our choice, not the user's. Fall back to js. An EXPLICIT
    // --adblock-engine=rust still errors out, so a deliberate choice is never
    // silently downgraded.
    if (!adblockEngineExplicit && adblockEngineName === 'rust') {
      console.log(formatLogMessage('warn', `${ADBLOCK_TAG} rust engine failed to load (${err.message}); falling back to js`));
      adblockEngineName = 'js';
      try {
        adblockMatcher = loadMatcher('js');
      } catch (fallbackErr) {
        console.log(`Error: Failed to load adblock engine 'js': ${fallbackErr.message}`);
        process.exit(1);
      }
    } else {
      console.log(`Error: Failed to load adblock engine '${adblockEngineName}': ${err.message}`);
      process.exit(1);
    }
  }
  const stats = adblockMatcher.getStats();
  const ruleDesc = stats.total != null
    ? `${stats.total} blocking rules`
    : `compiled engine (cached)`;
  if (!silentMode) console.log(messageColors.success(`Adblock enabled (${adblockEngineName}): Loaded ${ruleDesc} from ${rulesFiles.length} list${rulesFiles.length > 1 ? 's' : ''}`));
}

if (args.includes('--help') || args.includes('-h')) {
  console.log(`Usage: node nwss.js [options]

Options:
  --color, --colour              Enable colored console output for status messages
  -o, --output <file>            Output file for rules. If omitted, prints to console
  --compare <file>               Remove rules that already exist in this file before output
  --append                       Append new rules to output file instead of overwriting (requires -o)

Capture Mode (no browser is launched):
  --har <file|dir>               Build rules from a saved browser capture instead of scanning.
                                 Give a DIRECTORY to always use the newest capture in it -- capture
                                 filenames are timestamped so runs don't overwrite each other, so
                                 naming the folder keeps one command that never changes.
                                 Takes any of three formats, detected by content, not extension:
                                   DevTools HAR   F12 > Network > right-click > Save All As HAR
                                   Chrome net-log chrome --log-net-log=out.json <url>
                                   Firefox MOZ_LOG MOZ_LOG=timestamp,nsHttp:5 MOZ_LOG_FILE=... firefox <url>
                                 Exists because a real browser with a real content blocker sees
                                 request chains this scanner cannot reproduce. Matching, output
                                 formats, --output, --append and --compare all behave as in a scan.
                                 (--capture is an alias.)
  --site <index|substring>       Which configured site the capture belongs to. Without it, the site
                                 is matched to the capture's own page by domain; if none matches,
                                 nwss stops rather than attribute rules to pages never loaded.
    
Output Format Options:
  --localhost[=IP]               Output as IP domain.com (default: 127.0.0.1)
                                 Examples: --localhost, --localhost=0.0.0.0, --localhost=192.168.1.1
  --plain                        Output just domains (no adblock formatting)
  --dnsmasq                      Output as local=/domain.com/ (dnsmasq format)
  --dnsmasq-old                  Output as server=/domain.com/ (dnsmasq old format)
  --unbound                      Output as local-zone: "domain.com." always_null (unbound format)
  --privoxy                      Output as { +block } .domain.com (Privoxy format)
  --pihole                       Output as (^|\\.)domain\\.com$ (Pi-hole regex format)
  --adblock-rules                Generate adblock filter rules with resource type modifiers (requires -o)
  
Request Blocking:
  --block-ads=<file>             Block ads/trackers using EasyList format rules (||domain.com^, /ads/*, etc)
                                 Works at request-level for maximum performance
                                 Supports comma-separated lists: --block-ads=easylist.txt,easyprivacy.txt
  --adblock-engine=<js|rust>     Matcher backend for --block-ads (default: auto)
                                 auto = 'rust' when adblock-rs is installed, else 'js'
                                 'rust' uses Brave's adblock-rs (much faster on large lists; needs: npm i adblock-rs)

Per-config settings file (.nwssconfig):
  Place a .nwssconfig file in the project root to define per-config settings.
  When a config filename matches a key in .nwssconfig, those settings are used.
  CLI flags merge with and override .nwssconfig settings.
  See README.md for format details.

General Options:
  --debug                        Force debug mode globally
  --silent                       Suppress normal console logs
  --titles                       Add ! <url> title before each site's group
  --dumpurls                     Dump matched URLs into matched_urls.log
  --dry-run                      Console output only: show matching regex, titles, whois/dig/searchstring results, and adblock rules
  --compress-logs                Compress log files with gzip (requires --dumpurls)
  --sub-domains                  Output full subdomains instead of collapsing to root
  --no-interact                  Disable page interactions globally
  --ghost-cursor                 Use ghost-cursor Bezier mouse movements (requires: npm i ghost-cursor)
  --custom-json <file>           Use a custom config JSON file instead of config.json
  --headful                      Launch browser with GUI (not headless)
  --keep-open                    Keep browser open after scan completes (use with --headful)
  --allow-fullscreen             Allow sites to use the Fullscreen API. By default it is
                                 neutralized so sites can't hijack the window in --headful
  --use-puppeteer-core           Use puppeteer-core with system Chrome instead of bundled Chromium
  --use-obscura                  Connect to running Obscura CDP server (ws://127.0.0.1:9222 or OBSCURA_WS env)
                                 Skips fingerprint injection — Obscura provides built-in stealth
  --use-cloak                    Launch CloakBrowser's patched Chromium instead of Chrome (needs the
                                 optional 'cloakbrowser' package and a licence key; one concurrent
                                 session on the free key). Skips fingerprint injection — it sets its own
  --load-extension <path>        Load unpacked Chrome extension from directory
  --cdp                          Enable Chrome DevTools Protocol logging (now per-page if enabled)
  --remove-dupes                 Remove duplicate domains from output (only with -o)
  --eval-on-doc                 Globally enable evaluateOnNewDocument() for Fetch/XHR interception
  --help, -h                     Show this help menu
  --version                      Show script version
  --max-concurrent <number>      Maximum concurrent site processing (1-50, overrides config/default)
  --dig-max-concurrent <number>  Cap concurrent dig subprocesses (default 6, 0 = uncapped); paces DNS bursts under high --max-concurrent
  --dig-retry-failed [number]    On total dig failure, do N extra TCP attempts with a longer backoff before giving up (default 2, 0 = off); for bursty/flaky resolvers
  --dig-retry-backoff <ms>       Backoff before each --dig-retry-failed attempt (default 3000, capped 60000); raise to outlast longer resolver bursts
  --dnsignore-auto               After the run, auto-append newly-detected dead domains (SERVFAIL/REFUSED only, never timeout) to .dnsignore, deduped
  --cleanup-interval <number>    Browser restart interval in URLs processed (1-1000, overrides config/default)
  --remove-tempfiles             Show a summary of the Chrome/Puppeteer temp-file cleanup
                                 (the cleanup itself always runs). Only entries this
                                 run created, or leftovers older than 15 minutes with
                                 no live browser attached, are removed

Validation Options:
  --cache-requests               Cache HTTP requests to avoid re-requesting same URLs within scan
  --dns <ip[,ip,...]>            Resolver(s) for the DNS pre-check, nettools' dig, and — when they map to a
                                 known DoH provider — Chrome's page navigation via DoH on direct connections
                                 (skipped under proxy/VPN; not whois). Overrides /etc/resolv.conf.
                                 One pins all queries to it; several rotate per query.
  --doh-disable                  Opt out of the Chrome-navigation DoH pinning (default: off). Chrome then
                                 resolves via system resolv.conf; --dns still pins the pre-check and dig.
  --dns-cache                    Persist dig/whois results to disk between runs (dig 20h / whois 36h TTL, 2000-entry cap each),
                                 plus the DNS pre-check negative cache (NXDOMAIN only, 12h TTL, .dnsnegcache)
  --no-dns-precheck              Disable per-URL DNS resolution check before page navigation.
                                 By default, URLs whose hostname doesn't resolve are skipped
                                 immediately (saves ~5-15s of Puppeteer time per dead host).
  --show-dead-domains            At end of scan, list hostnames that did not resolve / were
                                 unreachable (NXDOMAIN/ENODATA + ERR_NAME_NOT_RESOLVED/ERR_ADDRESS_UNREACHABLE).
                                 Excludes blocks/timeouts (those mean the domain is alive). For pruning.
  --validate-config              Validate config.json file and exit
  --validate-rules [file]        Validate rule file format (uses --output/--compare files if no file specified)
  --clean-rules [file]           Clean rule files by removing invalid lines and optionally duplicates (uses --output/--compare files if no file specified)
  --test-validation              Run domain validation tests and exit
  --clear-cache                  Clear persistent cache before scanning (improves fresh start performance)
  --ignore-cache                 Bypass all smart caching functionality during scanning
  
Global config.json options:
  ignoreDomains: ["domain.com", "*.ads.com"]     Domains to completely ignore (supports wildcards)
  ignoreDomainsByUrl: ["regex1", "regex2"]       Regex patterns; if any request URL matches, the request's root domain is ignored for the rest of the scan
  blockDomainsByUrl: ["regex1", "regex2"]        Regex patterns; if any request URL matches, ALL subsequent requests on that root domain (and subdomains) are aborted via Puppeteer for the rest of the scan
  blocked: "regex" or ["regex1", "regex2"]        Global regex patterns to block requests (combined with per-site blocked)
  js_redirect_timeout: <ms>                       Default JS-redirect wait for sites that don't set their own.
                                                  Per-site values win. 0 disables the wait (see the per-site
                                                  entry below: it costs ~a third of this on EVERY url)
  whois_server_mode: "random" or "cycle"      Default server selection mode for all sites (default: random)
  ignore_similar: true/false                      Ignore domains similar to already found domains (default: true)
  ignore_similar_threshold: 80                    Similarity threshold percentage for ignore_similar (default: 80)
  ignore_similar_ignored_domains: true/false      Ignore domains similar to ignoreDomains list (default: true)
  max_concurrent_sites: 6                        Maximum concurrent site processing (1-50, default: 6)
  resource_cleanup_interval: 80                  Browser restart interval in URLs processed (1-1000, default: 80)
  disable_ad_tagging: true/false                 Disable Chrome AdTagging to prevent ad frame throttling (default: true)

Per-site config.json options:
  url: "site" or ["site1", "site2"]          Single URL or list of URLs
  filterRegex: "regex" or ["regex1", "regex2"]  Patterns to match requests
  regex_and: true/false                       Use AND logic for multiple filterRegex patterns (default: false)
                                              When true, ALL regex patterns must match the same URL
  
Redirect Handling Options:
  max_redirects: 10                          Cap on redirects nwss TRACKS, not whether they are followed --
                                             Chrome follows them regardless. 0 tracks none, 1 tracks one,
                                             default 10 tracks ten. Counts committed navigations, so a
                                             server-side 30x chain is ONE hop however long it is (Chrome
                                             commits once); JS/meta redirects count separately. A tracked
                                             destination joins first-party (unless redirect_first_party:
                                             false) and updates the final URL for output; untracked stays
                                             third-party, so it remains eligible for filterRegex/dig.
  js_redirect_timeout: 5000                  Milliseconds to wait for JavaScript redirects (default: 5000).
                                             Effective spend is a THIRD of this on every URL whether it
                                             redirects or not. 0 skips the wait entirely -- the fastest
                                             option. Only redirects landing AFTER navigation settles stop
                                             being tracked; HTTP 30x and inline location.href redirects
                                             commit during load and are still tracked. Requests on the
                                             landed page are captured either way.
  detect_js_patterns: true/false             Analyze page source for redirect patterns (default: true)
  redirect_timeout_multiplier: 1.5          Increase timeout for redirected URLs (default: 1.5)

  comments: "text" or ["text1", "text2"]       Documentation/notes - ignored by script
  searchstring: "text" or ["text1", "text2"]   Text to search in response content (requires filterRegex match)
  ignore_similar: true/false                   Override global ignore_similar setting for this site
  ignore_similar_threshold: 80                 Override global similarity threshold for this site
  ignore_similar_ignored_domains: true/false   Override global ignore_similar_ignored_domains for this site
  searchstring_and: "text" or ["text1", "text2"] Text to search with AND logic - ALL terms must be present (requires filterRegex match)
  curl: true/false                             Use curl to download content for analysis (default: false)
                                               Note: curl respects filterRegex but ignores resourceTypes filtering
  grep: true/false                             Use grep instead of JavaScript for pattern matching (default: false)
                                               Note: requires curl=true, uses system grep command for faster searches
  blocked: "regex" or ["regex1", "regex2"]    Regex patterns to block requests
  css_blocked: "#sel" or ["#selector", ".class"]  CSS selectors to hide elements
  resourceTypes: "script" or ["script", "stylesheet"]  Only process requests of these resource types (default: all)
  interact: true/false                         Simulate mouse movements/clicks
  isBrave: true/false                          Spoof Brave browser detection
  userAgent: "chrome"|"chrome_mac"|"chrome_linux"|"firefox"|"firefox_mac"|"firefox_linux"|"safari"  Desktop User-Agent (defaults to "chrome" if unset; set false to scan with the raw headless UA)
  interact_intensity: "low"|"medium"|"high"     Interaction simulation intensity (default: medium)
  delay: <milliseconds>                        Delay after load (default: 6000, capped at 2000ms unless delay_uncapped: true)
  delay_uncapped: true/false                   Honor 'delay' up to half the per-URL timeout instead of the 2s default cap. Use for sites with setTimeout-deferred lazy ad/tracker loaders that fire well past the standard post-networkidle window
  reload: <number>                             TOTAL page loads, not extra reloads (default: 1).
                                               1 = initial load only (no reload); 2 = one reload.
  forcereload: true/false or ["domain1.com", "domain2.com"]  Force cache-clearing reload for all URLs or specific domains
  cookies: {"name": "value"} or [{...}]        Set cookies BEFORE the page loads, for sites that gate on a cookie at load time.
                                               Short form scopes each cookie to the site's own host, path "/".
                                               Long form takes name/value plus optional domain, path, secure,
                                               httpOnly, sameSite (Strict|Lax|None) and expires. Re-seeded after
                                               clear_sitedata so reloads see them too.
  local_storage: {"name": "value"} or [{...}]   Write localStorage entries BEFORE the page loads, for gates that
                                               read Web Storage instead of a cookie. Numbers/booleans are
                                               stringified; objects/arrays are JSON.stringify'd. Runs before the
                                               page's own scripts on every document, so reloads and
                                               clear_sitedata need no re-seed. Written only in the top document,
                                               matched on the registrable domain, so an http->https upgrade,
                                               a port change or a redirect to another subdomain still seeds
                                               (a different registrable domain does not). Removed when the
                                               URL ends.
  session_storage: {"name": "value"} or [{...}]  As local_storage, but sessionStorage (no teardown needed --
                                               it dies with the page).
  clear_sitedata: true/false                   Clear all cookies, cache, storage before each load (default: false)
  clear_sitedata_full_on_reload: true/false    With clear_sitedata: true, also clear heavy storage (IndexedDB, WebSQL, service workers) between reloads — quick mode (cookies+cache+local/session storage) is the default for reloads; this flag promotes them to full clears at ~100-500ms latency cost per reload. Use for sites with IndexedDB/service-worker-backed session caps. Off by default.
  subDomains: 1/0                              Output full subdomains (default: 0)
  localhost: true/false                        Force localhost output (127.0.0.1)
  localhost_0_0_0_0: true/false                Force localhost output (0.0.0.0)
  dnsmasq: true/false                          Force dnsmasq output (local=/domain.com/)
  dnsmasq_old: true/false                      Force dnsmasq old output (server=/domain.com/)
  unbound: true/false                          Force unbound output (local-zone: "domain.com." always_null)
  privoxy: true/false                          Force Privoxy output ({ +block } .domain.com)
  pihole: true/false                           Force Pi-hole regex output ((^|\\.)domain\\.com$)
  source: true/false                           Save page source HTML after load
  firstParty: true/false                       Allow first-party matches (default: false)
  thirdParty: true/false                       Allow third-party matches (default: true)
  redirect_first_party: true/false             Treat redirect-destination domains as first-party (default: true).
                                              false keeps redirect targets third-party so filterRegex/dig can match
                                              them (e.g. capturing an ad/cloak redirect's end domain)
  screenshot: true/false/\"force\"                Capture screenshot (true=on failure, \"force\"=always)
  headful: true/false                          Launch browser with GUI for this site
  fingerprint_protection: true/false/"random" Enable fingerprint spoofing: true/false/"random"
  adblock_rules: true/false                    Generate adblock filter rules with resource types for this site
  even_blocked: true/false                     Add matching rules even if requests are blocked (default: false)
  
  bypass_cache: true/false                     Skip all caching for this site's URLs (default: false)
  referrer_headers: "url" or ["url1", "url2"] Set referrer header for realistic traffic sources
  custom_headers: {"Header": "value"}         Add custom HTTP headers to requests
  referrer_disable: ["url1", "url2"]         Disable referrer headers for specific URLs

Cloudflare Protection Options:
  cloudflare_phish: true/false                 Auto-click through Cloudflare phishing warnings (default: false)
  cloudflare_bypass: true/false               Auto-solve Cloudflare "Verify you are human" challenges (default: false)
  cloudflare_parallel_detection: true/false    Log which challenge types a page carries, under --debug (default: true)
  cloudflare_max_retries: <number>            Maximum retry attempts for Cloudflare operations (default: 2)
  cloudflare_retry_on_error: true/false       Enable retry logic for Cloudflare operations (default: true)
                                               Note: Automatically detects and exits on redirect loops to prevent endless loading

FlowProxy Protection Options:
  flowproxy_detection: true/false              Enable flowProxy protection detection and handling (default: false)
  flowproxy_page_timeout: <milliseconds>       Page timeout for flowProxy sites (default: 45000)
  flowproxy_nav_timeout: <milliseconds>        Navigation timeout for flowProxy sites (default: 45000)
  flowproxy_js_timeout: <milliseconds>         JavaScript challenge timeout (default: 15000)
  flowproxy_delay: <milliseconds>              Delay for rate limiting (default: 30000)
  flowproxy_additional_delay: <milliseconds>   Additional processing delay (default: 3000)

Advanced Options:
  evaluateOnNewDocument: true/false           Inject fetch/XHR interceptor in page (for this site)
  cdp: true/false                            Enable CDP logging for this site Inject fetch/XHR interceptor in page
  cdp_specific: "d.com" or ["d1.com", "d2.com"]  Enable CDP logging only for specific domains in the URL list
  interact_duration: <milliseconds>           Duration of interaction simulation (default: 2000)
  interact_scrolling: true/false              Enable scrolling simulation (default: true)
  interact_clicks: true/false                 Enable element clicking simulation (default: false)
  interact_typing: true/false                 Enable typing simulation (default: false)
  click_elements: "sel" or ["sel1","sel2"]    After load, click these CSS selectors in order, main frame + iframes
                                              (organic nav / play button). Honors realistic_click + cursor_mode "ghost"; missing skipped
  click_wait: <milliseconds>                  Per-click: max wait for the element to appear + settle/nav after (default: 5000)
  cursor_mode: "ghost"                        Use ghost-cursor Bezier mouse (requires: npm i ghost-cursor)
  ghost_cursor_speed: <number>                Ghost-cursor speed multiplier (default: auto)
  ghost_cursor_hesitate: <milliseconds>       Delay before ghost-cursor clicks (default: 50)
  ghost_cursor_overshoot: <pixels>            Max ghost-cursor overshoot distance (default: auto)
  ghost_cursor_duration: <milliseconds>       Ghost-cursor interaction duration (default: interact_duration or 2000)
  whois: ["term1", "term2"]                   Check whois data for ALL specified terms (AND logic)
  whois-or: ["term1", "term2"]                Check whois data for ANY specified term (OR logic)
  whois_server_mode: "random" or "cycle"      Server selection mode: random (default) or cycle through list
  whois_server: "whois.domain.com" or ["server1", "server2"]  Custom whois server(s) - single server or randomized list (default: system default)
  whois_max_retries: 2                       Maximum retry attempts per domain (default: 2)
  whois_timeout_multiplier: 1.5              Timeout increase multiplier per retry (default: 1.5)
  whois_use_fallback: true                   Add TLD-specific fallback servers (default: true)
  whois_retry_on_timeout: true               Retry on timeout errors (default: true)
  whois_retry_on_error: true                 Retry on connection/other errors (default: true)
  whois_delay: <milliseconds>                Delay between whois requests for this site (default: global whois_delay)
  dig: ["term1", "term2"]                     Check dig output for ALL specified terms (AND logic)
  dig-or: ["term1", "term2"]                  Check dig output for ANY specified term (OR logic)
  goto_options: {"waitUntil": "domcontentloaded"} Custom page.goto() options (default: {"waitUntil": "domcontentloaded"})
  dig_subdomain: true/false                    Use subdomain for dig lookup instead of root domain (default: false)
  digRecordType: "A"                          DNS record type for dig (default: A)

VPN Options (requires sudo, affects system routing — not isolated per-site during concurrent scans):
  vpn: "/etc/wireguard/wg0.conf"              WireGuard config file path
  vpn: { config: "wg-us", interface: "wg0",   WireGuard with options: health_check, test_host,
         health_check: true, retry: true }      retry, max_retries
  openvpn: "/path/to/server.ovpn"             OpenVPN config file path (uses embedded credentials)
  openvpn: { config: "server.ovpn",           OpenVPN with options: username, password,
             username: "user",                  auth_file, health_check, test_host, retry,
             password: "pass",                  max_retries, connect_timeout, extra_args
             health_check: true,
             retry: true,
             max_retries: 2,
             connect_timeout: 30000 }

  window_cleanup: true/false/"realtime"/"all"  Window cleanup mode:
                                               true/false - Close extra windows after URL group completes (default: false)
                                               "realtime" - Continuously cleanup oldest pages when threshold exceeded
                                               "all" - Aggressive cleanup of all content pages after group
                                                       (both modes spare a page still marked as processing)
  window_cleanup_threshold: <number>           For realtime mode: max pages to keep open (default: 8)

Referrer Header Options:
  referrer_headers: "https://google.com"       Single referrer URL
  referrer_headers: ["url1", "url2"]           Random selection from array  
  referrer_headers: {"mode": "random_search", "search_terms": ["term1"]} Smart search engine traffic
  referrer_headers: {"mode": "social_media"}   Random social media referrers
  referrer_headers: {"mode": "direct_navigation"} No referrer (direct access)
  referrer_headers: {"mode": "news_sites"}     Random news website referrers
  referrer_headers: {"mode": "custom", "url": "https://example.com"} Custom referrer URL
  referrer_headers: {"mode": "mixed"}          Mixed referrer types for varied traffic
  referrer_disable: ["https://example.com/no-ref", "sensitive-site.com"] Disable referrer for specific URLs
  custom_headers: {"Header": "Value"}          Additional HTTP headers
`);
  process.exit(0);
}

// --- Configuration File Loading ---
const configPathIndex = args.findIndex(arg => arg === '--custom-json');
const configPath = (configPathIndex !== -1 && args[configPathIndex + 1]) ? args[configPathIndex + 1] : 'config.json';
let config;
try {
  if (!fs.existsSync(configPath)) {
    console.error(`❌ Config file not found: ${configPath}`);
    process.exit(1);
  }
  if (forceDebug && configPath !== 'config.json') {
    console.log(formatLogMessage('debug', `Using custom config file: ${configPath}`));
  }
  const raw = fs.readFileSync(configPath, 'utf8');
  config = JSON.parse(raw);
} catch (e) {
  console.error(`❌ Failed to load config file (${configPath}):`, e.message);
  process.exit(1);
}
// Extract config values while ignoring 'comments' field at global and site levels
const { 
  sites = [], 
  ignoreDomains = [],
  ignoreDomainsByUrl = [],
  blockDomainsByUrl = [],
  blocked: globalBlocked = [],
  js_redirect_timeout: globalJsRedirectTimeout,
  whois_delay = 3000, 
  whois_server_mode = 'random', 
  ignore_similar = true, 
  ignore_similar_threshold = 80, 
  ignore_similar_ignored_domains = true,
  disable_ad_tagging = true,
  max_concurrent_sites = 6,
  resource_cleanup_interval = 80,
  comments: globalComments,
  ...otherGlobalConfig
} = config;

// A global js_redirect_timeout becomes the default for sites that do not set
// their own. The per-site key was the only way to control this wait, and it costs
// roughly js_redirect_timeout/3 on EVERY url whether that url redirects or not --
// so turning it down across a 63-site config meant 63 duplicated lines. Per-site
// values still win, so a config can switch the wait off globally and keep it for
// the few sites that need late-JS-redirect tracking.
//
// Applied HERE, before the --validate-config block below and before the scan
// loop, so both see the same effective config. Doing it in only one place is the
// divergence that let a config validate clean while every scan warned about it.
if (globalJsRedirectTimeout !== undefined) {
  if (typeof globalJsRedirectTimeout === 'number' && globalJsRedirectTimeout >= 0) {
    for (const site of sites) {
      if (site && typeof site === 'object' && site.js_redirect_timeout === undefined) {
        site.js_redirect_timeout = globalJsRedirectTimeout;
      }
    }
  } else {
    console.warn(formatLogMessage('warn', `[config] global 'js_redirect_timeout' must be a number >= 0, got ${JSON.stringify(globalJsRedirectTimeout)} — ignoring it`));
  }
}

// --validate-config runs here, after `config` and `sites` are populated.
// Previously this block lived above the config load and triggered a TDZ
// "Cannot access 'config' before initialization" error.
if (validateConfig) {
  console.log(`\n${messageColors.processing('Validating configuration file...')}`);
  try {
    // Run the scan-path normaliser FIRST, so --validate-config reports what a
    // scan would actually report and validates the values a scan would actually
    // see. It was skipped here entirely, which meant the typo detector and its
    // "did you mean" suggestions, the boolean coercions and the string->array
    // coercions -- the messages most worth having BEFORE a scan -- only appeared
    // once a scan was already underway. A config could therefore print
    // "Configuration is valid!" while every scan warned about an unknown key
    // whose value was being ignored (measured: two sites carrying a bogus
    // 'follow_redirects').
    //
    // Mutating in place is safe here: the process exits at the end of this block,
    // so nothing downstream depends on the un-normalised objects.
    const normaliserWarnings = [];
    const normaliserErrors = [];
    for (let i = 0; i < sites.length; i++) {
      const { warnings: nWarn, errors: nErr } = normalizeSiteConfig(sites[i], i);
      normaliserWarnings.push(...nWarn);
      normaliserErrors.push(...nErr);
    }

    const validation = validateFullConfig(config, { forceDebug, silentMode });

    // Validate referrer_headers format
    for (const site of sites) {
       if (site.referrer_headers && typeof site.referrer_headers === 'object' && !Array.isArray(site.referrer_headers)) {
         const refValidation = validateReferrerConfig(site.referrer_headers);
         if (!refValidation.isValid) {
           console.warn(`⚠ Invalid referrer_headers configuration: ${refValidation.errors.join(', ')}`);
         }
         if (refValidation.warnings.length > 0) {
           console.warn(`⚠ Referrer warnings: ${refValidation.warnings.join(', ')}`);
         }
       }
       // Validate referrer_disable format
       if (site.referrer_disable) {
         const disableValidation = validateReferrerDisable(site.referrer_disable);
         if (!disableValidation.isValid) {
           console.warn(`⚠ Invalid referrer_disable configuration: ${disableValidation.errors.join(', ')}`);
         }
         if (disableValidation.warnings.length > 0) {
           console.warn(`⚠ Referrer disable warnings: ${disableValidation.warnings.join(', ')}`);
         }
       }
    }

    // Validate VPN configurations
    for (const site of sites) {
      if (site.vpn) {
        const vpnNorm = normalizeVpnConfig(site.vpn);
        const vpnValidation = validateVpnConfig(vpnNorm);
        if (!vpnValidation.isValid) {
          console.warn(`⚠ Invalid vpn configuration for ${site.url}: ${vpnValidation.errors.join(', ')}`);
        }
        if (vpnValidation.warnings.length > 0) {
          vpnValidation.warnings.forEach(w => console.warn(`⚠ VPN warning for ${site.url}: ${w}`));
        }
      }
      if (site.openvpn) {
        const ovpnNorm = normalizeOvpnConfig(site.openvpn);
        const ovpnValidation = validateOvpnConfig(ovpnNorm);
        if (!ovpnValidation.isValid) {
          console.warn(`⚠ Invalid openvpn configuration for ${site.url}: ${ovpnValidation.errors.join(', ')}`);
        }
        if (ovpnValidation.warnings.length > 0) {
          ovpnValidation.warnings.forEach(w => console.warn(`⚠ OpenVPN warning for ${site.url}: ${w}`));
        }
      }
      if (site.vpn && site.openvpn) {
        console.warn(`⚠ ${site.url} has both vpn and openvpn configured — only one will be used (vpn takes precedence)`);
      }
    }

    // Print the per-site findings. They were collected into
    // validation.siteValidations all along and then thrown away, so a failing
    // config only ever reported "Errors: 0 global, 1 site-specific" with no way
    // to learn WHICH key was wrong short of reading validate_rules.js.
    const printSiteFindings = () => {
      for (const err of normaliserErrors) {
        console.log(`${messageColors.error('  ✗')} ${err}`);
      }
      for (const w of normaliserWarnings) {
        console.log(`${messageColors.warn('  ⚠')} ${w}`);
      }
      for (const err of validation.globalErrors) {
        console.log(`${messageColors.error('  ✗')} ${err}`);
      }
      for (const sv of (validation.siteValidations || [])) {
        for (const err of (sv.errors || [])) {
          console.log(`${messageColors.error('  ✗')} ${err}`);
        }
        for (const w of (sv.warnings || [])) {
          console.log(`${messageColors.warn('  ⚠')} ${w}`);
        }
      }
    };

    const configIsValid = validation.isValid && normaliserErrors.length === 0;
    if (configIsValid) {
      console.log(`${messageColors.success('✅ Configuration is valid!')}`);
      console.log(`${messageColors.info('Summary:')} ${validation.summary.validSites}/${validation.summary.totalSites} sites valid`);
      if (validation.summary.sitesWithWarnings > 0 || normaliserWarnings.length > 0) {
        console.log(`${messageColors.warn('⚠ Warnings:')} ${validation.summary.sitesWithWarnings} site(s) from validation, ${normaliserWarnings.length} from normalisation`);
        printSiteFindings();
      }
      process.exit(0);
    } else {
      console.log(`${messageColors.error('❌ Configuration validation failed!')}`);
      console.log(`${messageColors.error('Errors:')} ${validation.globalErrors.length} global, ${validation.summary.sitesWithErrors} site-specific, ${normaliserErrors.length} from normalisation`);
      printSiteFindings();
      process.exit(1);
    }
  } catch (validationErr) {
    console.error(`❌ Validation failed: ${validationErr.message}`);
    process.exit(1);
  }
}

// Pre-compile global blocked regexes ONCE (used in every processUrl call).
// Was: bare `.map(pattern => new RegExp(pattern))` which hard-threw at
// module load on a single bad pattern, killing scan startup. Helper now
// warns + skips so the rest of the config can still run.
const globalBlockedRegexes = compilePatternList('blocked (global)', globalBlocked);

// Cache compiled regexes by pattern string — avoids recompiling same patterns across URLs
const _compiledRegexCache = new Map();
function getCompiledRegex(pattern) {
  let compiled = _compiledRegexCache.get(pattern);
  if (!compiled) {
    compiled = new RegExp(pattern.replace(/^\/(.*)\/$/, '$1'));
    // Evict the single oldest entry (Map preserves insertion order → FIFO)
    // instead of .clear() — a full wipe at 2000 forces every live pattern to
    // recompile at once (cache stampede).
    if (_compiledRegexCache.size > 2000) _compiledRegexCache.delete(_compiledRegexCache.keys().next().value);
    _compiledRegexCache.set(pattern, compiled);
  }
  return compiled;
}
function getCompiledRegexes(patterns) {
  if (!patterns) return [];
  const arr = Array.isArray(patterns) ? patterns : [patterns];
  return arr.map(p => getCompiledRegex(p));
}

// compilePatternList now lives in lib/pattern-list.js: lib/har.js reads the
// same config keys and cannot require nwss.js (requiring the CLI entry point
// would run a scan), so a copy there was the only way to interpret them -- and
// it interpreted `blocked` as a domain list instead of a URL regex.

// Per-pattern match counters for the `blocked` regex (site + global,
// combined). Keyed by RegExp.source so the same pattern appearing in both
// site and global lists rolls up into one row. Reported at scan end so
// stale patterns that match zero requests are easy to spot and prune.
const _blockedPatternHits = new Map();

// Pre-split ignoreDomains into exact Set (O(1) lookup) and wildcard array
const _ignoreDomainsExact = new Set();
const _ignoreDomainsWildcard = [];
for (const pattern of ignoreDomains) {
  if (pattern.includes('*')) {
    _ignoreDomainsWildcard.push(pattern);
  } else {
    _ignoreDomainsExact.add(pattern);
  }
}

// Compile ignoreDomainsByUrl patterns once — match request URLs to dynamically ignore domains.
// Bad patterns warn (via compilePatternList) instead of silently dropping.
const _ignoreDomainsByUrlRegexes = compilePatternList('ignoreDomainsByUrl', ignoreDomainsByUrl, getCompiledRegex);
// Runtime Set of domains marked ignored by URL pattern matches — shared across all sites in this scan
const _dynamicallyIgnoredDomains = new Set();

// blockDomainsByUrl: symmetric to ignoreDomainsByUrl but for active
// blocking via Puppeteer's request.abort(). When a request URL matches
// one of these regex patterns, the request's root domain is added to
// _dynamicallyBlockedDomains; subsequent requests on that domain (and
// its subdomains, via parent-walk in matchesDynamicBlock) get aborted
// before reaching the network. The triggering request itself is also
// aborted -- same "gate fires immediately after trigger" semantic the
// ignoreDomainsByUrl path uses for the dynamic Set short-circuit.
const _blockDomainsByUrlRegexes = compilePatternList('blockDomainsByUrl', blockDomainsByUrl, getCompiledRegex);
const _dynamicallyBlockedDomains = new Set();

// Apply global configuration overrides with validation
// Priority: Command line args > config.json > defaults
const MAX_CONCURRENT_SITES = (() => {
  // Check command line argument first
  if (maxConcurrentSites !== null) {
    if (maxConcurrentSites >= CONCURRENCY_LIMITS.MIN && maxConcurrentSites <= CONCURRENCY_LIMITS.MAX) {
      if (forceDebug) console.log(formatLogMessage('debug', `Using command line max_concurrent_sites: ${maxConcurrentSites}`));
      return maxConcurrentSites;
    } else {
      console.warn(`⚠ Invalid --max-concurrent value: ${maxConcurrentSites}. Must be ${CONCURRENCY_LIMITS.MIN}-${CONCURRENCY_LIMITS.MAX}. Using config/default value.`);
    }
  }
  
  // Check config.json value
  if (typeof max_concurrent_sites === 'number' && max_concurrent_sites >= CONCURRENCY_LIMITS.MIN && max_concurrent_sites <= CONCURRENCY_LIMITS.MAX) {
    if (forceDebug) console.log(formatLogMessage('debug', `Using config max_concurrent_sites: ${max_concurrent_sites}`));
    return max_concurrent_sites;
  } else if (max_concurrent_sites !== CONCURRENCY_LIMITS.DEFAULT) {
    console.warn(`⚠ Invalid config max_concurrent_sites value: ${max_concurrent_sites}. Using default: ${CONCURRENCY_LIMITS.DEFAULT}`);
  }
  
  // Use default
  return CONCURRENCY_LIMITS.DEFAULT;
})();


const RESOURCE_CLEANUP_INTERVAL = (() => {
  // Check command line argument first
  if (cleanupInterval !== null) {
    if (cleanupInterval > 0 && cleanupInterval <= 1000) {
      if (forceDebug) console.log(formatLogMessage('debug', `Using command line resource_cleanup_interval: ${cleanupInterval}`));
      return cleanupInterval;
    } else {
      console.warn(`⚠ Invalid --cleanup-interval value: ${cleanupInterval}. Must be 1-1000. Using config/default value.`);
    }
  }
  
  // Check config.json value
  if (typeof resource_cleanup_interval === 'number' && resource_cleanup_interval > 0 && resource_cleanup_interval <= 1000) {
    if (forceDebug) console.log(formatLogMessage('debug', `Using config resource_cleanup_interval: ${resource_cleanup_interval}`));
    return resource_cleanup_interval;
  } else if (resource_cleanup_interval !== 80) {
    console.warn(`⚠ Invalid config resource_cleanup_interval value: ${resource_cleanup_interval}. Using default: 80`);
  }
  
  // Use default
  return 80;
})();

// Perform cache clear after config is loaded for custom cache paths
if (clearCache && dryRunMode) {
  clearPersistentCache({
    silent: silentMode,
    forceDebug,
    cachePath: config.cache_path || '.cache'
  });
}

// Also clear for custom cache paths in normal mode if not already cleared
if (clearCache && !dryRunMode && config.cache_path && config.cache_path !== CACHE_LIMITS.DEFAULT_CACHE_PATH) {
  clearPersistentCache({
    silent: silentMode,
    forceDebug,
    cachePath: config.cache_path
  });
}

// Initialize smart cache system AFTER config is loaded (unless --ignore-cache is used)
if (ignoreCache) {
  smartCache = null;
  if (forceDebug) console.log(formatLogMessage('debug', 'Smart cache disabled by --ignore-cache flag'));
} else {
smartCache = createSmartCache({
  ...config,
  cache_requests: cacheRequests, // NEW: Pass request caching flag
  forceDebug,
  max_concurrent_sites: MAX_CONCURRENT_SITES,  // Pass concurrency info
  cache_aggressive_mode: MAX_CONCURRENT_SITES > CONCURRENCY_LIMITS.HIGH_CONCURRENCY_THRESHOLD,  // Auto-enable for high concurrency
  cache_max_size: config.cache_max_size || CACHE_LIMITS.DEFAULT_MAX_SIZE
});
}

// Add safe domain processing helper after smartCache initialization
function safeMarkDomainProcessed(domain, context, metadata) {
  if (smartCache) {
    try {
      if (typeof smartCache.markDomainProcessed === 'function') {
        smartCache.markDomainProcessed(domain, context, metadata);
      } else {
        // Fallback: trigger cache via shouldSkipDomain
        smartCache.shouldSkipDomain(domain, context);
      }
    } catch (cacheErr) {
      if (forceDebug) {
        console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Error marking domain: ${cacheErr.message}`));
      }
    }
  }
}

// Global deduplication for nettools to avoid redundant lookups across all URLs
// Whois: keyed by root domain only (whois data is consistent for entire domain)
// Dig: keyed by specific subdomain+config (DNS records can vary by subdomain)
const globalProcessedWhoisDomains = new Set();
const globalProcessedDigDomains = new Set();

// Handle --clean-rules after config is loaded (so we have access to sites)
if (cleanRules || cleanRulesFile) {
  const filesToClean = cleanRulesFile ? [cleanRulesFile] : [outputFile, compareFile].filter(Boolean);
  
  if (filesToClean.length === 0) {
    console.error('❌ --clean-rules requires either a file argument or --output/--compare files to be specified');
    process.exit(1);
  }
  
  console.log(`\n${messageColors.processing('Cleaning rule files...')}`);
  let overallSuccess = true;
  let totalCleaned = 0;
  
  // Check if we're cleaning the same file we want to use for output
  const cleaningOutputFile = outputFile && filesToClean.includes(outputFile);
  
  if (cleaningOutputFile && forceDebug) {
    console.log(formatLogMessage('debug', `Output file detected: will clean ${outputFile} first, then continue with scan`));
  }
  
  for (const file of filesToClean) {
    console.log(`\n${messageColors.info('Cleaning:')} ${file}`);

    // Check if file exists before trying to clean it
    if (!fs.existsSync(file)) {
      if (file === outputFile) {
        // If it's the output file that doesn't exist, that's OK - we'll create it during scan
        const modeText = appendMode ? 'created (append mode)' : 'created';
        console.log(`${messageColors.info('📄 Note:')} Output file ${file} doesn't exist yet - will be ${modeText} during scan`);
        continue;
      } else {
        // For other files (like compare files), this is an error
        console.log(`${messageColors.error('❌ Failed:')} File not found: ${file}`);
        overallSuccess = false;
        continue;
      }
    }

    try {
      const cleanResult = cleanRulesetFile(file, null, { 
        forceDebug, 
        silentMode, 
        removeDuplicates: removeDupes,
        backupOriginal: true,
        dryRun: dryRunMode
      });
      
      if (cleanResult.success) {
        if (dryRunMode) {
          if (cleanResult.wouldModify) {
            console.log(`${messageColors.info('🔍 Dry run:')} Would remove ${cleanResult.stats.removed} lines (${cleanResult.stats.invalid} invalid, ${cleanResult.stats.duplicates} duplicates)`);
          } else {
            console.log(`${messageColors.success('✅ Dry run:')} File is already clean - no changes needed`);
          }
        } else {
          if (cleanResult.modified) {
            console.log(`${messageColors.success('✅ Cleaned:')} Removed ${cleanResult.stats.removed} lines, preserved ${cleanResult.stats.valid} valid rules`);
            if (cleanResult.backupCreated) {
              console.log(`${messageColors.info('💾 Backup:')} Original file backed up`);
            }
            totalCleaned += cleanResult.stats.removed;

            if (cleaningOutputFile && file === outputFile) {
              console.log(`${messageColors.info('📄 Note:')} File cleaned - new rules will be ${appendMode ? 'appended' : 'written'} during scan`);
            }
          } else {
            console.log(`${messageColors.success('✅ Clean:')} File was already valid - no changes needed`);
          }
        }
      } else {
        console.log(`${messageColors.error('❌ Failed:')} ${cleanResult.error}`);
        overallSuccess = false;
      }
    } catch (cleanErr) {
      console.error(`❌ Failed to clean ${file}: ${cleanErr.message}`);
      overallSuccess = false;
    }
  }
  
  // Determine if we should continue with scanning
  const shouldContinueScanning = sites && sites.length > 0 && outputFile;
  const cleanedOutputFileForScanning = outputFile && filesToClean.includes(outputFile);
  
  if (overallSuccess) {
    if (dryRunMode) {
      console.log(`\n${messageColors.info('🔍 Dry run completed successfully!')}`);
      process.exit(0);
    } else {
      console.log(`\n${messageColors.success('✅ All rule files cleaned successfully!')} Total lines removed: ${totalCleaned}`);
      
      // Continue with scan if we have sites to process and we cleaned the output file
      if (shouldContinueScanning && cleanedOutputFileForScanning) {
        const actionText = appendMode ? 'append new rules to' : 'write rules to';
        console.log(`${messageColors.info('📄 Continuing:')} Proceeding with scan to ${actionText} ${outputFile}`);
        // Don't exit - continue with scanning
      } else {
        process.exit(0);
      }
    }
  } else {
    console.log(`\n${messageColors.error('❌ Some rule files failed to clean!')}`);
    process.exit(1);
  }
}

// Track dry run output for file writing
let dryRunOutput = [];

// --- Log File Setup ---
let debugLogFile = null;
let matchedUrlsLogFile = null;
let adblockRulesLogFile = null;
if (forceDebug || dumpUrls) {
  // Create logs folder if it doesn't exist
  const logsFolder = 'logs';
  if (!fs.existsSync(logsFolder)) {
    fs.mkdirSync(logsFolder, { recursive: true });
    console.log(formatLogMessage('debug', `Created logs folder: ${logsFolder}`));
  }

  // Generate timestamped log filenames
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-').replace('T', '_').slice(0, -5);
 
if (forceDebug) {
  debugLogFile = path.join(logsFolder, `debug_requests_${timestamp}.log`);
  console.log(formatLogMessage('debug', `Debug requests will be logged to: ${debugLogFile}`));
}

if (dumpUrls) {
    matchedUrlsLogFile = path.join(logsFolder, `matched_urls_${timestamp}.log`);
    console.log(messageColors.processing('Matched URLs will be logged to:') + ` ${matchedUrlsLogFile}`);

    // Also create adblock rules log file with same timestamp
    adblockRulesLogFile = path.join(logsFolder, `adblock_rules_${timestamp}.txt`);
    console.log(messageColors.processing('Adblock rules will be saved to:') + ` ${adblockRulesLogFile}`); 
  }
}

// --- Buffered Log Writer ---
// Avoids blocking I/O on every intercepted request in debug/dumpurls mode
const _logBuffers = new Map();  // filePath -> string[]
const LOG_FLUSH_INTERVAL = 2000; // Flush every 2 seconds
const LOG_BUFFER_MAX_RETAINED = 10000; // Cap a file's retry backlog (lines) so a permanently unwritable path can't grow memory unboundedly
let _logFlushTimer = null;

function bufferedLogWrite(filePath, entry) {
  if (!filePath) return;
  if (!_logBuffers.has(filePath)) {
    _logBuffers.set(filePath, []);
  }
  _logBuffers.get(filePath).push(entry);
}

function flushLogBuffers() {
  for (const [filePath, entries] of _logBuffers) {
    if (entries.length === 0) continue;
    try {
      // Synchronous append on purpose: the batched 2s flush is small, and a
      // blocking append cannot overlap the next timer tick (it holds the event
      // loop for its duration) — eliminating the interleaved concurrent-append
      // hazard of the old async fs.writeFile({flag:'a'}). Clear ONLY after the
      // write succeeds, so a transient failure retries next tick instead of
      // being silently dropped (the old code cleared before the async write
      // confirmed). Bounded so a permanently unwritable path can't grow memory.
      fs.appendFileSync(filePath, entries.join(''));
      entries.length = 0;
    } catch (err) {
      console.warn(formatLogMessage('warn', `Failed to flush log buffer to ${filePath}: ${err.message}`));
      if (entries.length > LOG_BUFFER_MAX_RETAINED) entries.length = 0;
    }
  }
}

// Synchronous flush for exit handlers — guarantees data is written before process exits
function flushLogBuffersSync() {
  for (const [filePath, entries] of _logBuffers) {
    if (entries.length > 0) {
      try {
        fs.appendFileSync(filePath, entries.join(''));
      } catch (err) { /* best effort on exit */ }
      entries.length = 0;
    }
  }
}

// Start periodic flush if any logging is enabled
if (forceDebug || dumpUrls) {
  // Last-resort flush. The periodic timer is unref'd and gets cleared at the end
  // of the run, and the inline flush happens before that point, so an entry
  // buffered afterwards would otherwise die with the process. Nothing
  // demonstrably arrives that late today -- nettools' lookups are bounded by
  // their own 5-8s timeouts and finish well before the final flush, verified by
  // comparing line counts against a 6s and a 25s whois -- but the buffer is
  // shared by every writer, so the guarantee should not rest on that timing.
  // Safe to double up: flushLogBuffersSync empties each array after writing it,
  // so this and the SIGINT / SIGTERM / inline calls cannot duplicate lines.
  // Synchronous work only, which is all an 'exit' listener may do.
  process.on('exit', flushLogBuffersSync);
  _logFlushTimer = setInterval(flushLogBuffers, LOG_FLUSH_INTERVAL);
  _logFlushTimer.unref(); // Don't keep process alive just for flushing
}

// Log comments if debug mode is enabled and comments exist
if (forceDebug && globalComments) {
  const commentList = Array.isArray(globalComments) ? globalComments : [globalComments];
  console.log(formatLogMessage('debug', `Global comments found: ${commentList.length} item(s)`));
  commentList.forEach((comment, idx) => console.log(formatLogMessage('debug', `  Comment ${idx + 1}: ${comment}`)));
}
// --- Global CDP Override Logic --- [COMMENT RE-ADDED PREVIOUSLY, relevant to old logic]
// If globalCDP is not already enabled by the --cdp flag,
// check if any site in config.json has `cdp: true`. If so, enable globalCDP.
// This allows site-specific config to trigger CDP logging for the entire session.
// Note: Analysis suggests CDP should ideally be managed per-page for comprehensive logging.
// (The code block that utilized this logic for a global CDP variable has been removed
// as CDP is now handled per-page based on 'enableCDP' and 'siteConfig.cdp')

/**
 * Extracts the root domain from a given URL string using the psl library.
 * For example, for 'http://sub.example.com/path', it returns 'example.com'.
 *
 * @param {string} url - The URL string to parse.
 * @returns {string} The root domain, or the original hostname if parsing fails (e.g., for IP addresses or invalid URLs), or an empty string on error.
 */
// rootDomainForHost comes from lib/har.js -- ONE derivation, shared with the
// capture path, netlog/mozlog and scripts/cbcdn-hosts.js. nwss.js had its own
// memoized copy: verdict-identical over 26 hosts, but with its own cache, and
// a bug fixed in one copy stayed live in the other. It did: both pinned the
// url each cache key was cut from (V8 keeps a substring as a SlicedString
// referencing its parent), measured at 20.0MB held here for 5000 hosts in 4KB
// urls where the hostnames need 0.3MB. The shared one flattens its keys.
function getRootDomain(url) {
  try { return rootDomainForHost(new URL(url).hostname); }
  catch { return ''; }
}

/**
 * Safely extracts hostname from a URL, handling malformed URLs gracefully
 * @param {string} url - The URL string to parse
 * @param {boolean} getFullHostname - If true, returns full hostname; if false, returns root domain
 * @returns {string} The hostname/domain, or empty string if URL is invalid
*/
function safeGetDomain(url, getFullHostname = false) {
  try {
    const parsedUrl = new URL(url);
    if (getFullHostname) {
      return parsedUrl.hostname;
    } else {
      return getRootDomain(url);
    }
  } catch (urlError) {
    // Log malformed URLs for debugging
    if (forceDebug) {
      console.log(formatLogMessage('debug', `Malformed URL skipped: ${url} (${urlError.message})`));
    }
    return '';
  }
}

/**
 * Checks if a URL matches any domain in the cdp_specific list
 * @param {string} url - The URL to check
 * @param {Array} cdpSpecificList - Array of domains that should have CDP enabled
 * @returns {boolean} True if URL matches a domain in the list
 */
function shouldEnableCDPForUrl(url, cdpSpecificList) {
  if (!cdpSpecificList || !Array.isArray(cdpSpecificList) || cdpSpecificList.length === 0) {
    return false;
  }
  
  try {
    const urlHostname = new URL(url).hostname;
    return cdpSpecificList.some(domain => {
      // Remove protocol if present and clean domain
      const cleanDomain = domain.replace(/^https?:\/\//, '').replace(/\/.*$/, '');
      // Match exact hostname or subdomain
      return urlHostname === cleanDomain || urlHostname.endsWith('.' + cleanDomain);
    });
  } catch (urlErr) {
    return false;
  }
}

/**
 * Helper function to check if a URL should be processed (valid HTTP/HTTPS)
 * @param {string} url - URL to validate
 * @param {boolean} forceDebug - Debug logging flag
 * @returns {boolean} True if URL is valid for processing
 */
function shouldProcessUrl(url, forceDebug) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch (err) {
    if (forceDebug) console.log(formatLogMessage('debug', `Invalid URL for processing: ${url}`));
    return false;
  }
}

/**
 * Check if URL should bypass all caching for this site
 * @param {string} url - URL to check
 * @param {Object} siteConfig - Site configuration
 * @returns {boolean} True if should bypass cache
 */
function shouldBypassCacheForUrl(url, siteConfig) {
  return siteConfig.bypass_cache === true;
}

// ability to use wildcards in ignoreDomains
// Cache compiled wildcard regexes to avoid recompilation on every request
const _wildcardRegexCache = new Map();

// Generic parent-walk helper: returns true if `domain` or any of its
// parents (one label at a time, up to the TLD) is present in `set`.
// Mirrors the static/dynamic parent-walk inside matchesIgnoreDomain but
// usable against an arbitrary single Set -- consumed by
// matchesDynamicBlock below. matchesIgnoreDomain keeps its inline
// dual-Set probe so the hot path stays single-split, but new single-Set
// consumers (block, future similar features) share this helper.
function _domainOrParentInSet(set, domain) {
  if (set.size === 0) return false;
  if (set.has(domain)) return true;
  const parts = domain.split('.');
  for (let i = 1; i < parts.length; i++) {
    if (set.has(parts.slice(i).join('.'))) return true;
  }
  return false;
}

/**
 * Block-side counterpart to the ignore gate. Returns true if `domain`
 * (or any of its parents) has been added to _dynamicallyBlockedDomains
 * by an earlier blockDomainsByUrl pattern match. Called per-request to
 * decide whether to request.abort() before the static blocked-regex
 * check fires.
 */
function matchesDynamicBlock(domain) {
  return _domainOrParentInSet(_dynamicallyBlockedDomains, domain);
}

// `_ignorePatterns` is intentionally unused (underscore-marked): every caller
// and the grep/curl/nettools/searchstring callback contract pass the ignore
// list as a 2nd arg, but the ignore-state actually lives in the module-level
// _dynamicallyIgnoredDomains / _ignoreDomainsExact Sets walked below. Kept in
// the signature only to preserve that shared call shape.
function matchesIgnoreDomain(domain, _ignorePatterns) {
  // Both dynamic and static ignore lists are walked parent-by-parent so a
  // subdomain of an ignored root inherits the ignore. Previously the
  // dynamic check was exact-only, creating an asymmetry: a static-config
  // `example.com` ignored cdn.example.com transitively, but a runtime
  // ignoreDomainsByUrl match for the same root (stored as root via
  // checkedRootDomain at line ~2993) did NOT cascade -- subdomains slipped
  // through to dig/whois/regex despite the root being ignored. Now
  // unified: parts split once, shared between both Set probes.
  const hasDynamic = _dynamicallyIgnoredDomains.size > 0;
  const hasExact   = _ignoreDomainsExact.size > 0;

  if (hasDynamic || hasExact) {
    // Exact-domain hit on either set wins early.
    if (hasDynamic && _dynamicallyIgnoredDomains.has(domain)) return true;
    if (hasExact   && _ignoreDomainsExact.has(domain))         return true;

    // Parent-walk: sub.ads.example.com → ads.example.com → example.com
    const parts = domain.split('.');
    for (let i = 1; i < parts.length; i++) {
      const parent = parts.slice(i).join('.');
      if (hasDynamic && _dynamicallyIgnoredDomains.has(parent)) return true;
      if (hasExact   && _ignoreDomainsExact.has(parent))         return true;
    }
  }

  // Slow path: wildcard patterns only
  const wildcards = _ignoreDomainsWildcard;
  const len = wildcards.length;
  for (let i = 0; i < len; i++) {
    const pattern = wildcards[i];
    let compiled = _wildcardRegexCache.get(pattern);
    if (!compiled) {
      const regexPattern = pattern
        .replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
        .replace(/\\\*/g, '.*');
      compiled = new RegExp(`^${regexPattern}$`);
      _wildcardRegexCache.set(pattern, compiled);
    }
    if (compiled.test(domain)) return true;
  }
  return false;
}

function setupFrameHandling(page, forceDebug) {
  // Track active frames and clear on navigation to prevent detached frame access
  let activeFrames = new Set(); // Use Set to track frame references
  
  // Handle frame creation with error suppression
  page.on('frameattached', async (frame) => {
    // Enhanced frame handling with detached frame protection
    try {
      // Test frame accessibility first with safe method
      let isFrameValid = false;
      try {
        frame.url(); // This will throw if frame is detached
        isFrameValid = true;
      } catch (e) {
        return; // Frame is already detached, skip
      }

      // Multiple checks for frame validity to prevent detached frame errors
      if (!frame) {
        if (forceDebug) {
          console.log(formatLogMessage('debug', `Skipping null frame`));
        }
        return;
      }
      
      // Enhanced frame validation with multiple safety checks
      let frameUrl;
      try {
        frameUrl = frame.url();
        
        // Check if frame is detached (if method exists)
        if (frame.isDetached && frame.isDetached()) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Skipping detached frame`));
          }
          return;
        }
        
        activeFrames.add(frame);
        
        if (forceDebug) {
          console.log(formatLogMessage('debug', `New frame attached: ${frameUrl || 'about:blank'}`));
        }
      } catch (frameAccessError) {
        // Frame is not accessible (likely detached)
        return;
      }

    } catch (detachError) {
      // Frame state checking can throw in 23.x, handle gracefully
      if (forceDebug) {
        console.log(formatLogMessage('debug', `Frame state check failed: ${detachError.message}`));
      }
      return;
    }

    
    if (frame !== page.mainFrame() && frame.parentFrame()) { // Only handle child frames
      let frameUrl;
        frameUrl = frame.url();
        
        // Don't try to navigate to frames with invalid/empty URLs
        if (!frameUrl ||
            frameUrl === 'about:blank' ||
            frameUrl === '' ||
            frameUrl === 'about:srcdoc' ||
            frameUrl.startsWith('about:') ||
            frameUrl.startsWith('data:') ||
            frameUrl.startsWith('blob:') ||
            frameUrl.startsWith('chrome-error://') ||
            frameUrl.startsWith('chrome-extension://')) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Skipping frame with invalid/special URL: ${frameUrl}`));
          }
          return;
        }
        
        // Validate URL format before attempting navigation
        try {
          const parsedUrl = new URL(frameUrl);
          // Only process http/https URLs
          if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
            if (forceDebug) {
              console.log(formatLogMessage('debug', `Skipping frame with non-http protocol: ${frameUrl}`));
            }
            return;
          }
        } catch (urlErr) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Skipping frame with malformed URL: ${frameUrl}`));
          }
          return;
        }
        // REMOVED: Don't try to manually navigate frames
        // Let frames load naturally - manual navigation often causes Protocol errors
        // await frame.goto(frame.url(), { waitUntil: 'domcontentloaded', timeout: 5000 });
        
        try {        
        if (forceDebug) {
          console.log(formatLogMessage('debug', `Frame will load naturally: ${frameUrl}`));
        }
       
      } catch (err) {
        // Suppress "Cannot navigate to invalid URL" errors but log others
        if (!err.message.includes('Cannot navigate to invalid URL') && 
            !err.message.includes('Protocol error')) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Frame handling error: ${err.message}`));
          }
        }
      }
    }
  });
  // Handle frame navigations - clear stale tracking and monitor activity
  page.on('framenavigated', (frame) => {

    // Main frame navigated - clear all tracked frames to prevent stale references
    if (frame === page.mainFrame()) {
      activeFrames.clear();
      return;
    }

    // Skip child frames not in our active set
    if (!activeFrames.has(frame)) return;

    let frameUrl;
    try {
      frameUrl = frame.url();
    } catch (urlErr) {
      // Frame likely detached during navigation
      return;
    }
    if (forceDebug &&
        frameUrl &&
        frameUrl !== 'about:blank' &&
        frameUrl !== 'about:srcdoc' &&
        !frameUrl.startsWith('about:') &&
        !frameUrl.startsWith('data:') &&
        !frameUrl.startsWith('chrome-error://') &&
        !frameUrl.startsWith('chrome-extension://')) {
      console.log(formatLogMessage('debug', `Frame navigated to: ${frameUrl}`));
    }
  });

  // Optional: Handle frame detachment for cleanup
  page.on('framedetached', (frame) => {
    // Remove from active tracking
    activeFrames.delete(frame); // This works for both Map and Set
    

    if (forceDebug) {
      let frameUrl;
      try {
        frameUrl = frame.url();

      if (frameUrl &&
          frameUrl !== 'about:blank' &&
          frameUrl !== 'about:srcdoc' &&
          !frameUrl.startsWith('about:') &&
          !frameUrl.startsWith('chrome-error://') &&
          !frameUrl.startsWith('chrome-extension://')) {
        console.log(formatLogMessage('debug', `Frame detached: ${frameUrl}`));
      }
      } catch (urlErr) {
        // Frame already detached, can't get URL - this is expected
        return;
      }

    }
  });
}

// --- Main Asynchronous IIFE (Immediately Invoked Function Expression) ---
// This is the main entry point and execution block for the network scanner script.
(async () => {

  // === CAPTURE MODE (--har / --capture) ===
  // Read a browser's own saved capture instead of driving a browser. The point
  // is that a real browser with a real content blocker sees request chains this
  // scanner cannot reproduce: anti-adblock loaders of the AdShield family walk a
  // fallback host list that no local configuration triggers -- not CDP
  // interception, and not a declarativeNetRequest extension producing a genuine
  // ERR_BLOCKED_BY_CLIENT -- but a real Firefox with real uBO walks in full.
  //
  // Everything downstream is the live path's: the same per-site matching, the
  // same formatRules(), the same processResults() and handleOutput(), so every
  // output format, --output, --append, --compare, --dnsmasq and the rest work
  // exactly as they do for a scan.
  if (captureFile) {
    let capture;
    try {
      capture = parseCapture(captureFile);
    } catch (err) {
      console.error(messageColors.error(`❌ ${err.message}`));
      process.exit(1);
    }

    // Same per-site normalization the scan path runs at startup. It did not
    // run here at all: the capture branch returns long before that loop, so a
    // config reached this path un-normalized and several keys behaved
    // differently depending on which path read it. `dig: "104.26."` is the
    // one that matters most below -- every downstream consumer gates on
    // Array.isArray(), so the string form stayed inert here while the scan
    // path saw ["104.26."] -- but `blocked` and `resourceTypes` have the
    // identical shape and both feed capture matching.
    for (let i = 0; i < sites.length; i++) {
      const { warnings: nWarnings, errors: nErrors } = normalizeSiteConfig(sites[i], i);
      for (const e of nErrors) console.warn(messageColors.error('⚠ ' + e));
      for (const w of nWarnings) console.warn(messageColors.warn('⚠ [config] ' + w));
    }

    const chosenSites = selectSitesForCapture(sites, capture, captureSiteSel);
    if (chosenSites.length === 0) {
      const pageNote = capture.pageUrl ? ` (captured page: ${capture.pageUrl})` : '';
      console.error(messageColors.error(
        `❌ No site in the config matches this capture${pageNote}.`));
      console.error('   Pass --site <index|url-substring> to choose one explicitly.');
      process.exit(1);
    }

    if (!silentMode) {
      console.log(`\n${messageColors.processing('Capture:')} ${captureFile}`);
      // Naming a DIRECTORY is the way to keep one fixed command: captures are
      // timestamped so they never overwrite each other. Say which one was
      // chosen, or "newest" is a silent guess.
      if (capture.filePath && capture.filePath !== captureFile) {
        console.log(`  newest in dir : ${require('path').basename(capture.filePath)}`);
      }
      console.log(`  format        : ${capture.formatLabel}`);
      console.log(`  page          : ${String(capture.pageUrl).slice(0, 72)}`);
      console.log(`  requests      : ${capture.entries.length}`);
      if (capture.truncated) {
        console.log(messageColors.warn('  truncated     : browser was killed, not closed -- using everything up to the cut'));
      }
      const blocked = capture.entries.filter(e => e.blocked);
      if (capture.format === 'har') {
        console.log(`  blocked       : ${blocked.length} (status 0 -- your content blocker)`);
      } else if (capture.format === 'netlog') {
        console.log('  note          : a net-log omits extension-blocked requests entirely');
      } else {
        console.log('  note          : a MOZ_LOG logs channels before a blocker cancels them,');
        console.log('                  so blocked requests appear -- nothing is marked blocked');
      }
      console.log(`  sites matched : ${chosenSites.length}`);

      // ACTUATOR KEYS DO NOTHING HERE, AND SAYING SO IS THE POINT.
      //
      // A capture is a recording: there is no request to cancel and no
      // interceptor to install, so `blocked`, `blockDomainsByUrl` and
      // `ignoreDomainsByUrl` are never read on this path -- they are consumed
      // only by the live request handlers, which this branch returns long
      // before reaching. Nothing else said so, and a config can carry hundreds
      // of entries that read as active while having no effect since whenever
      // the pipeline switched to --har. Measured in the field: a 245-entry
      // `blocked` list including the exact bait domain under investigation,
      // inert for eight days, while the bait answered 200 in every capture.
      //
      // This is the failure mode lib/output.js already names -- "a config key
      // that reads as supported and silently is not is the failure mode worth
      // designing out, not re-discovering". Same class, one branch over.
      // These keys are now APPLIED to matching here, so what is worth saying is
      // the half that still cannot be reproduced: a recording cannot be made to
      // fetch a different host, so blocking one here never reveals the NEXT host
      // in a fallback chain the way a live scan or the PAC walk does.
      const inertKeys = [];
      // Counted through toPatternArray for the same reason the list is merged
      // that way: a string global list would otherwise report its CHARACTER
      // count -- `blocked: "ads\.invalid"` printed "blocked (global, 12)".
      const globalBlockedCount = toPatternArray(globalBlocked).length;
      if (globalBlockedCount) inertKeys.push(`blocked (global, ${globalBlockedCount})`);
      const siteBlocked = chosenSites.reduce((n, s) => n + toPatternArray(s.blocked).length, 0);
      if (siteBlocked) inertKeys.push(`blocked (per-site, ${siteBlocked})`);
      if (blockDomainsByUrl.length) inertKeys.push(`blockDomainsByUrl (${blockDomainsByUrl.length})`);
      if (ignoreDomainsByUrl.length) inertKeys.push(`ignoreDomainsByUrl (${ignoreDomainsByUrl.length})`);
      if (inertKeys.length) {
        console.log(`  verdict-only  : ${inertKeys.join(', ')}`);
        console.log('                  applied to matching, but a capture cannot fetch the NEXT');
        console.log('                  host -- use a live scan to walk a fallback chain');
      }
    }

    // ONE result per site, not per configured URL. A capture is a single page
    // load, so matching it once per URL in a multi-URL site emitted the same
    // rules two or three times over.
    const results0 = [];
    for (const siteConfig of chosenSites) {
      const siteUrls = Array.isArray(siteConfig.url) ? siteConfig.url : [siteConfig.url];
      // The page THIS site was loaded as, which is not always capture.pageUrl:
      // a Chrome HAR recorded with "Preserve log" holds one page per navigation
      // and pageUrl is pages[0]. Using that for first/third-party made the
      // scanned site read as third-party, and with firstParty:false it was
      // emitted as a rule for itself. Fall back to the site's configured url
      // before capture.pageUrl, so a mismatched page can never decide party.
      const siteUrl = pageUrlForSite(capture, siteUrls) || siteUrls.filter(Boolean)[0] || capture.pageUrl || '';
      // even_blocked means "a request we blocked still counts as evidence". A
      // capture's blocked flag means the USER'S blocker cancelled it, which is
      // the same question asked of a different blocker, so the site's own
      // setting decides here too.
      const { matchedDomains, hostsByKey, stats } = matchCaptureEntries(capture.entries, siteConfig, {
        pageUrl: siteUrl,
        ignoreDomains,
        includeBlocked: siteConfig.even_blocked === true,
        // The config's own blocked / ignore-by-url keys, so one config reaches
        // the same VERDICT whichever path runs it. The live path's side effect
        // -- aborting the request, which can advance a fallback chain -- cannot
        // be replayed into a recording; that is what a live scan and the PAC
        // walk are for.
        //
        // This comment used to end "the verdict is what diverged, and this
        // closes it", which was true of even_blocked and false of `blocked`:
        // passing the list closed nothing while the capture path matched it
        // against the HOSTNAME and the live path against the full URL, so only
        // a bare-hostname entry agreed. Both now compile it through
        // lib/pattern-list.js and test it against the url.
        // toPatternArray, not a bare spread: the GLOBAL list is destructured
        // from the config raw (normalizeSiteConfig only walks per-site config),
        // so `blocked: "ads\.invalid"` arrives here as a STRING -- and
        // [...'ads\.invalid'] is twelve single characters, one of which is
        // '.', which as a regex matches every url. Measured: every request
        // skipped as blocked and zero rules emitted. The live path never saw
        // this because it hands the raw value to compilePatternList, whose own
        // string guard then covers it; merging two lists first is what needs
        // the coercion up front.
        blocked: [...toPatternArray(globalBlocked), ...toPatternArray(siteConfig.blocked)],
        blockDomainsByUrl,
        ignoreDomainsByUrl
      });
      if (!silentMode) {
        console.log(`  matching      : ${stats.total} requests -> ${stats.considered} considered -> ${stats.matched} matched` +
          (stats.skippedBlocked ? ` (${stats.skippedBlocked} skipped as blocked)` : ''));
      }
      // dig / whois confirmation -- the same gate the live path puts in front
      // of matchedDomains. The implementation is shared with
      // scripts/har-rules.js (lib/capture-confirm.js) rather than written
      // here, because the two tools read the same config and the same capture
      // and have already disagreed once, over even_blocked.
      const netToolsResult = await confirmCaptureDomains(matchedDomains, hostsByKey, siteConfig, {
        whoisDelay: siteConfig.whois_delay !== undefined ? siteConfig.whois_delay : whois_delay,
        whoisServerMode: siteConfig.whois_server_mode || whois_server_mode,
        processedWhoisDomains: globalProcessedWhoisDomains,
        processedDigDomains: globalProcessedDigDomains,
        getRootDomain,
        dnsServers: dnsServersOverride,
        debugLogFile,
        forceDebug,
        ignoreDomains,
        matchesIgnoreDomain
      });
      if (netToolsResult.ran && !silentMode) {
        console.log(`  ${netToolsResult.tools.padEnd(14)}: ${netToolsResult.before} candidate(s) -> ` +
          `${netToolsResult.after} confirmed (${netToolsResult.before - netToolsResult.after} dropped)`);
      }
      results0.push({
        url: siteUrl,
        originalUrl: siteUrl,
        // The same globalOptions the live path builds -- without these the
        // output-format flags (--plain, --dnsmasq, --unbound, --pihole,
        // --localhost, --adblock-rules) are silently ignored and every format
        // emits adblock syntax.
        rules: formatRules(matchedDomains, siteConfig, {
          localhostIP,
          plainOutput,
          adblockRulesMode,
          dnsmasqMode,
          dnsmasqOldMode,
          unboundMode,
          privoxyMode,
          piholeMode,
          forceDebug
        }),
        success: true,
        finalUrl: siteUrl,
        redirectDomains: [],
        matchedRegexes: []
      });
    }
    let results = results0;

    results = processResults(results, sites, { forceDebug, silentMode, ignoreDomains });

    const outputResult = handleOutput(results, {
      outputFile,
      appendMode,
      compareFile,
      forceDebug,
      showTitles,
      removeDupes: removeDupes && outputFile,
      silentMode,
      dumpUrls,
      adblockRulesLogFile,
      ignoreDomains
    });
    if (!outputResult || outputResult.success === false) {
      console.error(messageColors.error('❌ Failed to write output files'));
      process.exit(1);
    }
    return;
  }

  // Declare userDataDir in outer scope for cleanup access
  let userDataDir = null;

  // Browser-level decision (the browser launches once per batch, so this can't
  // be per-site): only disable Chrome's pop-up blocker when at least one site
  // actually wants popups captured. A real browser blocks non-gesture
  // window.open(), so non-popup scans keep the blocker on for stealth.
  // capture_popups scans turn it off so non-gesture popunders (document-level
  // onclick / timer SDKs) fire and get captured too — gesture-triggered
  // popups already work via the synthetic-click path regardless of this flag.
  const wantPopups = Array.isArray(sites) && sites.some(s => s && s.capture_popups === true);
  if (wantPopups && forceDebug) {
    console.log(formatLogMessage('debug', `${POPUP_TAG} capture_popups set — launching with --disable-popup-blocking (non-gesture popunders allowed)`));
  }

  // DoH gate: any VPN site disables Chrome DoH (the tunnel resolves). Computed
  // here (not at module top) because `sites` is only initialized by this point.
  // Read by createBrowser's launch args; the startup log reports the decision.
  const anyVpnConfigured = Array.isArray(sites) && sites.some(s => s && (s.vpn || s.openvpn));
  // WireGuard ONLY, and deliberately not `anyVpnConfigured`. wg-quick applies
  // `DNS =` from the .conf natively (resolvconf / systemd-resolved), so the
  // system resolver really does become the tunnel's and local DoH would fight
  // it. OpenVPN on Linux never applies DNS itself -- not even 2.6's `--dns`,
  // which the man page defines as configuration handed to scripts/plugins --
  // and the directives that WOULD apply it (--up, --down, --script-security)
  // are in openvpn_vpn.js's BLOCKED_EXTRA_ARGS as root code-exec. Turning DoH
  // off for an OpenVPN site therefore disabled it on the strength of something
  // that was not happening: resolution fell back to plaintext port 53 on the
  // system resolver, i.e. adding a VPN made DNS less private than a direct
  // run, and on a host whose resolver is a local stub or on the LAN the query
  // never enters the tunnel at all.
  //
  // A WireGuard .conf with no `DNS =` line sets nothing either and keeps the
  // old deferral. Not narrowed further because nothing here reads the .conf,
  // and that case is no worse than it already was.
  const anyWireguardConfigured = Array.isArray(sites) && sites.some(s => s && s.vpn);
  if (dnsServersOverride.length > 0 && !silentMode) {
    if (dohDisabled) {
      console.log(formatLogMessage('info', `Chrome DoH disabled via --doh-disable — navigation uses system resolv.conf; --dns still pins the pre-check and dig.`));
    } else if (chromeDoh.templates) {
      console.log(formatLogMessage('info', `Chrome navigation will use DoH (automatic) on direct connections: ${chromeDoh.templates}${anyWireguardConfigured ? ' — WireGuard configured, so it defers to the tunnel\'s own DNS' : ' — deferred to proxy resolution on proxied sites'}`));
    } else {
      console.warn(formatLogMessage('warn', `--dns servers (${chromeDoh.unmapped.join(', ')}) have no known DoH endpoint — Chrome navigation stays on system resolv.conf; only the pre-check and dig are pinned. Known providers: Google, Cloudflare, Quad9, OpenDNS, AdGuard, CleanBrowsing, DNS.SB, Mullvad.`));
    }
  }

  /**
   * Creates a new browser instance with consistent configuration
   * Uses system Chrome and temporary directories to minimize disk usage
   * @returns {Promise<import('puppeteer').Browser>} Browser instance
   */
  // Latched, because a stale engine is a property of the MACHINE, not of the
  // page: repeating it per browser restart would train the operator to ignore
  // it. Memoised for the same reason -- the answer cannot change mid-run.
  let engineGapReported = false;
  let engineProbe = null;

  /**
   * Report the engine, but do NOT choose it.
   *
   * Every spoof surface derives from the pinned Chrome major, so they agree
   * with each other whatever browser is underneath -- which is how a real
   * 12-major gap went unseen: nwss drove system Chrome 145 while advertising
   * 157, and `typeof Iterator.concat === 'function'` is false on 145 and true
   * from 157, so one line of feature detection reads through the disguise.
   *
   * An earlier version of this PICKED the newest browser available rather than
   * the first path that exists. That is reverted deliberately and should not be
   * reintroduced without solving what it broke: preferring puppeteer's bundled
   * build made `scripts/test-seeding.js` fail intermittently on the
   * sessionStorage seed -- 3 of 5 runs, against 4 of 4 clean on the installed
   * Chrome, measured serially on one machine. Scans still produced rules, so
   * the damage would have been quiet. Surfacing the gap costs one `--version`
   * spawn and changes no behaviour; CLOSING it belongs in the installed
   * browser, where the package manager already offers the pinned major.
   */
  async function reportEngineGap(chosenPath) {
    if (engineGapReported) return engineProbe;
    engineGapReported = true;
    let target = chosenPath;
    if (!target) {
      // No system Chrome: puppeteer resolves its own download, so that is the
      // binary whose version matters.
      try { target = await puppeteer.executablePath(); } catch { target = null; }
    }
    if (!target) return null;
    const probe = await runProcess(target, ['--version'], { timeout: 5000 });
    const match = String(probe.stdout || '').match(/\b(\d+)\.\d+\.\d+\.\d+\b/);
    if (!match) return null;
    engineProbe = { major: parseInt(match[1], 10), version: match[0] };
    if (forceDebug) {
      console.log(formatLogMessage('debug', `Browser engine: ${engineProbe.version} (${target})`));
    }
    const spoofedMajor = parseInt(((USER_AGENT_COLLECTIONS.get('chrome') || '').match(/Chrome\/(\d+)/) || [])[1], 10);
    // `info`, not `warn`, and gated on silentMode -- the same shape as the VPN
    // concurrency notice: an environment-driven condition the operator should
    // see, not a failure of this run. The repo reserves `warn` for actual
    // errors, and scripts/test-seeding.js pins that an ordinary scan emits no
    // `[warn]` at all, which a per-run notice at that severity broke.
    if (Number.isFinite(spoofedMajor) && engineProbe.major < spoofedMajor && (forceDebug || !silentMode)) {
      console.log(formatLogMessage('info', `Browser engine is Chrome ${engineProbe.major} but the spoof advertises ${spoofedMajor}: a page can detect the difference by feature-probing APIs ${engineProbe.major} lacks, which no UA/UA-CH spoofing hides. Upgrading the installed Chrome closes it.`));
    }
    return engineProbe;
  }

  async function createBrowser(extraArgs = []) {
    // Obscura mode: connect to a running Obscura CDP server instead of launching Chrome
    if (useObscura) {
      const obscuraEndpoint = process.env.OBSCURA_WS || 'ws://127.0.0.1:9222/devtools/browser';
      if (forceDebug) console.log(formatLogMessage('debug', `Connecting to Obscura at ${obscuraEndpoint}`));
      try {
        const browser = await puppeteer.connect({ browserWSEndpoint: obscuraEndpoint });
        if (!silentMode) console.log(messageColors.success(`Connected to Obscura CDP at ${obscuraEndpoint}`));
        browser._nwssUserDataDir = null; // No temp dir to clean
        browser._nwssIsObscura = true;
        return browser;
      } catch (err) {
        console.error(formatLogMessage('error', `Failed to connect to Obscura: ${err.message}`));
        console.error(formatLogMessage('error', `Start Obscura first: obscura serve --port 9222 --stealth`));
        process.exit(1);
      }
    }

    // Create temporary user data directory that we can fully control and clean up
    const tempUserDataDir = path.join(os.tmpdir(), `puppeteer-${Date.now()}-${Math.random().toString(36).substring(7)}`);
    userDataDir = tempUserDataDir; // Store for cleanup tracking (use outer scope variable)

    // Try to find system Chrome installation to avoid Puppeteer downloads

    // Detect Puppeteer version for headless mode compatibility
    let headlessMode = launchHeadless;
    if (launchHeadless) {
      const puppeteerInfo = detectPuppeteerVersion();
      
      // Check if any site needs fingerprint protection — use stealth-friendly headless mode
      const needsStealth = sites.some(site => site.fingerprint_protection);
      
      if (puppeteerInfo.useShellMode) {
        if (needsStealth) {
          headlessMode = 'new'; // Full Chrome in headless — harder to detect than chrome-headless-shell
          if (forceDebug) console.log(formatLogMessage('debug', `Using headless=new for stealth (fingerprint_protection detected)`));
        } else {
          headlessMode = 'shell'; // Use fast chrome-headless-shell for 22.x+
          if (forceDebug) console.log(formatLogMessage('debug', `Using chrome-headless-shell (Puppeteer ${puppeteerInfo.version || 'v' + puppeteerInfo.majorVersion + '.x'})`));
        }
      } else {
        headlessMode = true; // Use regular headless for older versions
        if (forceDebug) console.log(formatLogMessage('debug', 'Could not detect Puppeteer version, using regular headless mode'));
      }
    } else {
      headlessMode = false; // Headful mode
    }

    const systemChromePaths = [
      // Linux / WSL
      '/usr/bin/google-chrome-stable',
      '/usr/bin/google-chrome',
      '/usr/bin/chromium-browser',
      '/usr/bin/chromium',
      '/snap/bin/chromium',
      // macOS
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Chromium.app/Contents/MacOS/Chromium'
    ];
    // V8 Optimization: Freeze the Chrome paths array since it's constant
    Object.freeze(systemChromePaths);


    // Under --use-cloak the binary is CloakBrowser's own patched Chromium,
    // resolved by the package. Choosing one here would point it at system
    // Chrome and the run would be ordinary Chrome under a stealth flag --
    // stealth that reports success while doing nothing.
    let executablePath = null;
    if (!useCloak) {
      for (const chromePath of systemChromePaths) {
        if (fs.existsSync(chromePath)) {
          executablePath = chromePath;
          if (forceDebug) console.log(formatLogMessage('debug', `Using system Chrome: ${chromePath}`));
          break;
        }
      }
      await reportEngineGap(executablePath);
    }
    if (usePuppeteerCore && !executablePath) {
      console.error(formatLogMessage('error', '--use-puppeteer-core requires a system Chrome installation. No Chrome found in standard paths.'));
      process.exit(1);
    }
    // chrome-headless-shell is a SEPARATE binary, and `headless: 'shell'` only
    // takes effect when puppeteer resolves the browser itself -- an explicit
    // executablePath makes it a no-op. That is why this setting sat INERT on
    // every machine with a system Chrome, and why it went live the moment the
    // engine chooser above started preferring the bundled build: measured, the
    // default run switched from google-chrome to
    // chrome-headless-shell-linux64/chrome-headless-shell.
    //
    // It is not a browser this scanner wants. Its UA carries the FULL build
    // (HeadlessChrome/156.0.8078.47) where real Chrome reduces it to X.0.0.0 --
    // no Chrome has exposed a build in the UA since the v101 reduction, so it
    // contradicts the spoof on every request -- and it loads no extensions,
    // which --load-extension needs. The existing `needsStealth` branch above
    // already prefers full Chrome for this reason; that preference was simply
    // unreachable while executablePath was always set.
    //
    // Costs some startup speed, which is what 'shell' was chosen for. Under
    // --use-cloak it is dropped for a second reason: CloakBrowser ships one
    // patched Chromium and nothing resolves the shell's name at all.
    if (headlessMode === 'shell' && (useCloak || !executablePath)) {
      headlessMode = true;
      if (forceDebug) {
        console.log(formatLogMessage('debug', useCloak
          ? `Using headless=true for CloakBrowser (no chrome-headless-shell binary)`
          : `Using headless=true: 'shell' would launch chrome-headless-shell, whose UA leaks the full build`));
      }
    }
    let browser;
    try {
      const launchConfig = {
      // Use system Chrome if available to avoid downloads
      executablePath: executablePath,
      // Force temporary user data directory for complete cleanup control
      userDataDir: tempUserDataDir,
      // Puppeteer 22.x headless mode optimization
      // Auto-detect best headless mode based on Puppeteer version
      headless: headlessMode,
      // Bypass TLS cert errors at the browser level (drives CDP
      // Security.setIgnoreCertificateErrors). Robust on new-headless Chrome,
      // where the --ignore-certificate-errors *flag* is increasingly ignored.
      // An ad/tracker scanner must reach self-signed / mismatched-cert ad and
      // embed domains; we observe traffic, we don't transmit secrets.
      acceptInsecureCerts: true,
      args: [
        // CRITICAL: Remove automation detection markers
        '--disable-blink-features=AutomationControlled',
        '--no-first-run',
        '--disable-default-apps',
        ...(keepBrowserOpen ? [] : ['--disable-component-extensions-with-background-pages']),
        // HIGH IMPACT: Normal Chrome behavior simulation
        '--password-store=basic',
        '--use-mock-keychain',
        '--disable-client-side-phishing-detection',
        '--enable-features=NetworkService',
        // DoH for Chrome's navigation resolver when --dns maps to a known
        // provider — but ONLY on direct connections. A proxied launch carries
        // a --proxy-server in extraArgs and does its own (remote) DNS, and a
        // WIREGUARD tunnel replaces the system resolver via wg-quick's `DNS =`.
        // In both cases local DoH is redundant and could resolve geo-split
        // domains to the wrong region, so it's skipped and Chrome defers to
        // them. OpenVPN is NOT in that set -- see anyWireguardConfigured above:
        // it sets no DNS on Linux, so skipping DoH there deferred to nothing.
        // 'automatic' keeps a system-DNS fallback if DoH is unreachable. Flags
        // omitted when not applicable.
        ...((chromeDoh.templates
             && !dohDisabled
             && !anyWireguardConfigured
             && !extraArgs.some(a => typeof a === 'string' && a.startsWith('--proxy-server')))
          ? ['--dns-over-https-mode=automatic', `--dns-over-https-templates=${chromeDoh.templates}`]
          : []),
        // Disk space controls - minimal cache for scanning workloads
        `--disk-cache-size=${CACHE_LIMITS.DISK_CACHE_SIZE}`,
        `--media-cache-size=${CACHE_LIMITS.MEDIA_CACHE_SIZE}`,
        '--disable-application-cache',
        '--disable-offline-load-stale-cache',
        '--disable-background-downloads',
        // DISK I/O REDUCTION: Eliminate unnecessary Chrome disk writes
        '--disable-breakpad',          // No crash dump files
        ...(keepBrowserOpen ? [] : ['--disable-component-update']),  // No component update downloads
        '--disable-logging',           // No Chrome internal log files
        '--log-level=3',               // Fatal errors only (suppresses verbose disk logging)
        '--no-service-autorun',        // No background service disk activity
        '--disable-domain-reliability', // No reliability monitor disk writes
        // Suppress Chrome's auto-update subsystem entirely in headful runs.
        // --disable-component-update + --disable-background-networking above
        // stop the network-level check, but Chrome's UI can still show the
        // "update available" toolbar dot / banner / "relaunch to update"
        // modal if Chrome has cached state from a prior check by the same
        // installed chrome binary. These two flags neutralize that:
        //   simulate-outdated-no-au=DATE — the no-auto-update simulation
        //     date is treated as DATE. Far-future date = never shows the
        //     'outdated' UI. Quotes around the date required by Chrome.
        //   check-for-update-interval=N — seconds between update checks.
        //     31536000 = 1 year. Even if the above somehow gets bypassed,
        //     the check itself won't fire within any reasonable scan.
        // Both are no-ops in pure headless modes but matter in --headful
        // and headless='new' (which can render UI in some cases).
        '--simulate-outdated-no-au="Tue, 31 Dec 2099 23:59:59 GMT"',
        '--check-for-update-interval=31536000',
        // PERFORMANCE: Disable non-essential Chrome features in a single flag
        // IMPORTANT: Chrome only reads the LAST --disable-features flag, so combine all into one
        //
        // Sign-in / profile suppression family (prevents the "Something went
        // wrong when opening your profile. Please sign out then sign in
        // again" popup that fires in headful when Chrome's sign-in/sync
        // subsystem can't make sense of our fresh-each-launch temp
        // userDataDir):
        //   AccountConsistencyMirror, AccountConsistencyDice
        //     Older Chrome's identity consistency layer. Disabling stops
        //     the sync subsystem from initialising at startup.
        //   ProfilePicker, EnableProfilePicker
        //     Two names for the same Chrome feature (renamed in Chrome
        //     ~120s). Disabling stops the profile-picker dialog that some
        //     Chrome versions display when launching with no recognised
        //     profile. Was the new offender in Chrome 148 for this case.
        //   IdentityConsistency
        //     Chrome's identity-consistency-with-google.com checks. Tries
        //     to read profile credentials at startup; trips the popup if
        //     profile is fresh/empty.
        //   SyncDisabledWithProfilePicker
        //     Sync subsystem variant that activates when profile picker
        //     would otherwise show. Disabling is harmless when picker is
        //     also disabled but covers the gap if a Chrome version honors
        //     only one of the two.
        //   SigninInterceptBubble
        //     Sign-in interception bubble that pops when Chrome detects
        //     'enterprise' sign-in patterns. Defensive.
        // Combined with --disable-sync + --allow-browser-signin=false
        // below + --profile-directory=Default flag (explicit profile name
        // instead of letting Chrome auto-detect/pick), this should fully
        // suppress sign-in popups in headful from Chrome 118 through 148+.
        //
        // ChromeWhatsNewUI: suppresses the post-update "What's New" page
        // that auto-opens in a new tab after Chrome installs an update —
        // not popunder-relevant but visually noisy in headful sessions.
        `--disable-features=AudioServiceOutOfProcess,VizDisplayCompositor,TranslateUI,BlinkGenPropertyTrees,Translate,BackForwardCache,AcceptCHFrame,SafeBrowsing,HttpsFirstBalancedModeAutoEnable,site-per-process,PaintHolding,AccountConsistencyMirror,AccountConsistencyDice,ProfilePicker,EnableProfilePicker,IdentityConsistency,SyncDisabledWithProfilePicker,SigninInterceptBubble,ChromeWhatsNewUI${disable_ad_tagging ? ',AdTagging' : ''}`,
        // Explicit profile directory — without this, Chrome may probe for
        // available profiles at launch and trigger the picker dialog (or
        // the "something went wrong" popup if no profile is found). With
        // a fresh temp userDataDir each launch, Chrome will create
        // 'Default' on its own; explicitly naming it skips the probe.
        '--profile-directory=Default',
        '--disable-ipc-flooding-protection',
        '--aggressive-cache-discard',
        '--memory-pressure-off',
        '--max_old_space_size=2048',   // V8 heap limit
        '--disable-prompt-on-repost',  // Fixes form popup on page reload
        // Disable Chrome's pop-up blocker (chrome://settings/content/popups)
        // ONLY when a site wants popups captured — lets non-gesture popunders
        // fire. Gated so non-popup scans keep the blocker on for stealth.
        ...(wantPopups ? ['--disable-popup-blocking'] : []),
        ...(keepBrowserOpen ? [] : ['--disable-background-networking']),
        '--no-sandbox',
        '--disable-setuid-sandbox',
        '--disable-dev-shm-usage',
        // --disable-sync is always-on (was previously dropped in --keep-open
        // mode, which let the sync subsystem init against our temp
        // userDataDir and pop the "Something went wrong when opening your
        // profile" dialog). Inspection during --keep-open doesn't need
        // sync; nothing in the scanner flow does.
        '--disable-sync',
        // Prevent the sign-in promo / account banner from appearing in
        // headful sessions. Same family of fixes as --disable-sync and the
        // AccountConsistency* features disabled above.
        '--allow-browser-signin=false',
        '--mute-audio',
        '--disable-translate',
        '--window-size=1920,1080',
        ...(keepBrowserOpen ? [] : ['--disable-extensions', '--disable-component-update']),
        ...(loadExtensionPaths.length ? [`--load-extension=${loadExtensionPaths.join(',')}`, '--enable-extensions'] : []),
        '--no-default-browser-check',
        '--safebrowsing-disable-auto-update',
        '--ignore-ssl-errors',
        '--ignore-certificate-errors',
        '--ignore-certificate-errors-spki-list',
        '--ignore-certificate-errors-ca-list',
        '--disable-web-security',
        '--allow-running-insecure-content',
        // Puppeteer 23.x: Enhanced performance and stability args
        '--disable-renderer-backgrounding',
        '--disable-backgrounding-occluded-windows',
        '--disable-background-timer-throttling',
        '--no-zygote', // Better process isolation
        // PERFORMANCE: Process and memory reduction for high concurrency
        '--renderer-process-limit=10',  // Cap renderer processes (default: unlimited)
        '--disable-accelerated-2d-canvas', // Software canvas only (we spoof it anyway)
        '--disable-hang-monitor',      // Remove per-renderer hang check overhead
        '--js-flags=--max-old-space-size=512', // Cap V8 heap per renderer to 512MB
        ...extraArgs,
        ],
        // Optimized timeouts for Puppeteer 23.x performance
        protocolTimeout: TIMEOUTS.PROTOCOL_TIMEOUT,
        slowMo: 0, // No artificial delays
        defaultViewport: null, // Use system default viewport
        ignoreDefaultArgs: ['--enable-automation', '--enable-blink-features=AutomationControlled'] // Avoid automation detection
      };
      // CloakBrowser's launch() takes its OWN option shape: it reads `headless`
      // and `args` by those names and forwards ONLY `launchOptions` to
      // puppeteer. Everything passed flat beside those two is therefore
      // dropped, silently -- MEASURED by intercepting puppeteer-core's launch,
      // not inferred: protocolTimeout, acceptInsecureCerts, userDataDir and
      // slowMo all arrived absent.
      //
      // acceptInsecureCerts is the one that was LIVE: puppeteer defaults it to
      // false, so under --use-cloak the CDP cert bypass never installed and a
      // scanner whose job is to reach self-signed ad and embed domains quietly
      // stopped reaching them.
      //
      // protocolTimeout was LATENT, and saying otherwise would overstate it:
      // puppeteer's fallback is `timeout ?? 180_000` and
      // TIMEOUTS.PROTOCOL_TIMEOUT is 180000, so the dropped value and the
      // default coincide TODAY. It is still a real defect -- editing that
      // constant would change every path except this one, with nothing said --
      // and it is the same drop as the other three, fixed by the same nesting.
      //
      // userDataDir goes through launchOptions and must STAY there. Cloak's
      // own TOP-LEVEL `userDataDir` is a different thing: it switches on
      // persistent-profile seeding, which writes <dir>/.cloakbrowser-seed and
      // pins one `--fingerprint=<seed>` across launches so a profile keeps one
      // identity. Nothing here wants that -- the dir is puppeteer-<ts>-<rand>,
      // fresh per run and swept at teardown, so there is no returning visitor
      // for a stable seed to be consistent with, and cloak's random per-launch
      // seed is the better identity. Forwarding it in launchOptions only gives
      // the browser the profile nwss declares, restoring the cleanup contract
      // browser._nwssUserDataDir records below.
      //
      // Nesting the same object is safe in both directions:
      // cloak sets executablePath, args, headless and ignoreDefaultArgs itself
      // AFTER spreading launchOptions, so a forwarded copy cannot override its
      // own choices, and its defaultViewport resolver returns the null we pass.
      const { headless: cloakHeadless, args: cloakArgs, ...puppeteerLaunchOptions } = launchConfig;
      browser = await puppeteer.launch(useCloak
        ? { headless: cloakHeadless, args: cloakArgs, launchOptions: puppeteerLaunchOptions }
        : launchConfig);
    } catch (launchErr) {
      // Falling back to normal Chrome here would be the worst outcome: the scan
      // would run, produce rules and report success while being exactly the
      // browser --use-cloak was passed to avoid. Named failure, non-zero exit.
      if (useCloak) {
        console.error(formatLogMessage('error', `CloakBrowser failed to launch: ${launchErr.message}`));
        if (launchErr && launchErr.name === 'CloakBrowserLicenseError') {
          console.error(formatLogMessage('error', `Set CLOAKBROWSER_LICENSE_KEY, or run: npx cloakbrowser login`));
          // Deliberately NOT advice about --max-concurrent: nwss runs ONE browser
          // for the whole scan (see createBrowser's single call site) and its
          // concurrency is over PAGES inside it, so a one-session key is enough
          // at any concurrency. Suggesting otherwise would send the operator to
          // throttle a setting that is not the cause.
          console.error(formatLogMessage('error', `A seat is consumed per browser session; nwss uses one, so concurrency is not the cause.`));
        }
        process.exit(1);
      }
      throw launchErr;
    }
    
    // Store the user data directory on the browser object for cleanup
    browser._nwssUserDataDir = tempUserDataDir;
    return browser;
   }


  const pLimit = (await import('p-limit')).default;
  // VPN connect/disconnect is per-URL (wgConnect/ovpnConnect at scan start,
  // wgDisconnect/ovpnDisconnect in the finally) and manipulates the SHARED
  // system routing table. Interface names are derived from a hash of the VPN
  // config and connect/disconnect is not refcounted, so two concurrent URLs
  // that share a VPN config resolve to the same interface and one task's
  // teardown rips the interface out from under the other mid-scan. Force
  // serial execution whenever any site uses vpn/openvpn — correctness over
  // throughput, and VPN scans are network-bound rather than CPU-bound anyway.
  const vpnInUse = sites.some(site => site.vpn || site.openvpn);
  const effectiveConcurrency = vpnInUse ? 1 : MAX_CONCURRENT_SITES;
  if (vpnInUse && MAX_CONCURRENT_SITES > 1 && (forceDebug || !silentMode)) {
    console.log(formatLogMessage('info', `${VPN_TAG} VPN configured — forcing concurrency 1 (was ${MAX_CONCURRENT_SITES}) to avoid routing-table races`));
  }
  const limit = pLimit(effectiveConcurrency);

  const perSiteHeadful = sites.some(site => site.headful === true);
  const launchHeadless = !(headfulMode || perSiteHeadful);
  // launch with no safe browsing
  let browser = await createBrowser();
  if (forceDebug) console.log(formatLogMessage('debug', `Launching browser with headless: ${launchHeadless}`));
  
  // Enhanced browser validation for Puppeteer 23.x
  try {
    const browserVersion = await browser.version();
    // The spawned PATH, not just the version: browser.version() reports the
    // same string for full Chrome and for chrome-headless-shell, so a swap
    // between them was invisible in this log.
    const spawnedBinary = (() => {
      try { return browser.process() ? browser.process().spawnfile : null; } catch { return null; }
    })();
    if (forceDebug) console.log(formatLogMessage('debug', `Browser launched successfully: ${browserVersion}${spawnedBinary ? ` [${spawnedBinary}]` : ''}`));
  } catch (versionError) {
    console.error(formatLogMessage('error', `Browser version check failed: ${versionError.message}`));
    throw new Error(`Browser startup validation failed: ${versionError.message}`);
  }

  // Log which headless mode is being used
  if (forceDebug && launchHeadless) {
    const needsStealth = sites.some(site => site.fingerprint_protection);
    const modeLabel = needsStealth ? 'headless=new (stealth mode)' : 'chrome-headless-shell (performance mode)';
    console.log(formatLogMessage('debug', `Using ${modeLabel}`));
  }

  // Initial cleanup of any existing Chrome temp files - always comprehensive on startup
  if (forceDebug) console.log(formatLogMessage('debug', 'Cleaning up any leftover temp files from previous runs...'));
  await cleanupChromeTempFiles({ 
    includeSnapTemp: true,  // Always clean snap dirs on startup
    forceDebug
  });

  // Set up cleanup on process termination
  process.on('SIGINT', async () => {
    if (forceDebug) console.log(formatLogMessage('debug', 'SIGINT received, performing cleanup...'));
    flushLogBuffersSync();
    if (_logFlushTimer) clearInterval(_logFlushTimer);
    await performEmergencyCleanup();
    process.exit(0);
  });

  process.on('SIGTERM', async () => {
    if (forceDebug) console.log(formatLogMessage('debug', 'SIGTERM received, performing cleanup...'));
    flushLogBuffersSync();
    if (_logFlushTimer) clearInterval(_logFlushTimer);
    await performEmergencyCleanup();
    process.exit(0);
  });

  // Emergency cleanup function
  async function performEmergencyCleanup() {
    try {
      if (browser && !browser.process()?.killed) {
        await handleBrowserExit(browser, {
          forceDebug,
          timeout: 5000,
          exitOnFailure: false,
          cleanTempFiles: true,
          userDataDir: browser._nwssUserDataDir
        });
      } else {
        // Browser already dead, just clean temp files
        await cleanupChromeTempFiles({ 
          includeSnapTemp: true, 
          forceDebug
        });
      }
    } catch (emergencyErr) {
      if (forceDebug) console.log(formatLogMessage('debug', `Emergency cleanup failed: ${emergencyErr.message}`));
    }
    wgDisconnectAll(forceDebug);
    ovpnDisconnectAll(forceDebug);
    cleanupCloudflareCache();
    try { await closeAllSocksRelays(forceDebug); } catch (_) {}
  }
 
  let siteCounter = 0;
  // totalUrls now calculated from allTasks.length after URL flattening

  // --- Global CDP (Chrome DevTools Protocol) Session --- [COMMENT RE-ADDED PREVIOUSLY, relevant to old logic]
  // NOTE: This CDP session is attached to the initial browser page (e.g., about:blank).
  // For comprehensive network logging per scanned site, a CDP session should ideally be
  // created for each new page context. This current setup might miss some site-specific requests.
  // (The code block for this initial global CDP session has been removed.
  // CDP is now handled on a per-page basis within processUrl if enabled.)

 
  // --- Global evaluateOnNewDocument for Fetch/XHR Interception ---
  // REMOVED: The old flawed global loop for evaluateOnNewDocument (Fetch/XHR interception) is removed.
  // This functionality is now correctly implemented within the processUrl function on the actual target page.


  /**
   * Processes a single URL: navigates to it, applies configurations (spoofing, interception),
   * monitors network requests, and extracts domains based on matching filterRegex.
   *
   * @param {string} currentUrl - The URL to scan.
   * @param {object} siteConfig - The configuration object for this specific site/URL from config.json.
   * @param {import('puppeteer').Browser} browserInstance - The shared Puppeteer browser instance.
   * @returns {Promise<object>} A promise that resolves to an object containing scan results.
   */
  async function processUrl(currentUrl, siteConfig, browserInstance) {
    // Preserve the original URL (before any redirect) for output display
    const originalRequestedUrl = currentUrl;
    // Track regex patterns that produced matches (for title comments in output)
    const matchedRegexPatterns = new Set();
    // V8 Optimization: Single destructuring to avoid multiple property lookups
    const {
      firstParty,
      thirdParty,
      subDomains,
      localhost,
      cloudflare_phish,
      cloudflare_bypass,
      flowproxy_detection,
      privoxy,
      pihole,
      even_blocked,
      comments,
      bypass_cache
    } = siteConfig;
    
    // Shared predicate: accepts true as well as 1. This tested `=== 1` only
    // while lib/har.js accepted both, so "subDomains": true was honoured from a
    // capture and ignored here, with nothing reporting the difference.
    const perSiteSubDomains = useSubDomainsFor({ subDomains }) ? true : subDomainsMode;
    // Add redirect and same-page loop protection
    // Number check (not ||) so max_redirects: 0 isn't swallowed as falsy → 10.
    const MAX_REDIRECT_DEPTH = (typeof siteConfig.max_redirects === 'number' && siteConfig.max_redirects >= 0)
      ? siteConfig.max_redirects : 10;
    const redirectHistory = new Set();
    let redirectCount = 0;
    const pageLoadHistory = new Map(); // Track same-page reloads
    const MAX_SAME_PAGE_LOADS = 3;
    let currentPageUrl = currentUrl;

    const flowproxyDetection = flowproxy_detection === true;
    
    const evenBlocked = even_blocked === true;
    // Log site-level comments if debug mode is enabled
    if (forceDebug && comments) {
      const siteComments = Array.isArray(comments) ? comments : [comments];
      console.log(formatLogMessage('debug', `Site comments for ${currentUrl}: ${siteComments.length} item(s)`));
      siteComments.forEach((comment, idx) => 
        console.log(formatLogMessage('debug', `  Site comment ${idx + 1}: ${comment}`))
      );
    }

   // Log bypass_cache setting if enabled
   if (forceDebug && bypass_cache === true) {
     console.log(formatLogMessage('debug', `Cache bypass enabled for all URLs in site: ${currentUrl}`));
   }

    if (firstParty === 0 && thirdParty === 0) {
      console.warn(`⚠ Skipping ${currentUrl} because both firstParty and thirdParty are disabled.`);
      return { url: currentUrl, rules: [], success: false, skipped: true };
    }

    // Determine CDP enablement based on cdp_specific or traditional cdp setting
    let shouldEnableCDPForThisUrl = false;
    if (siteConfig.cdp === true) {
      // If cdp: true is set, enable CDP for all URLs and ignore cdp_specific
      shouldEnableCDPForThisUrl = true;
      if (forceDebug && siteConfig.cdp_specific) {
        console.log(formatLogMessage('debug', `CDP enabled for all URLs via cdp: true - ignoring cdp_specific for ${currentUrl}`));
      }
    } else if (siteConfig.cdp_specific && Array.isArray(siteConfig.cdp_specific)) {
      // Only use cdp_specific if cdp is not explicitly set to true
      shouldEnableCDPForThisUrl = shouldEnableCDPForUrl(currentUrl, siteConfig.cdp_specific);
      if (forceDebug && shouldEnableCDPForThisUrl) {
        console.log(formatLogMessage('debug', `CDP enabled for ${currentUrl} via cdp_specific domain match`));
      }
    } else {
      shouldEnableCDPForThisUrl = false;
    }

    let page = null;
    let reloadLoopWatch = null;
    // Hoisted so the finally below can undo it: cookies seeded for this URL are
    // removed there, and a const inside the try is not in scope in the finally.
    let seededCookies = [];
    // Same reason: the finally removes the localStorage entries seeded for this
    // URL, and needs the origin they were scoped to. sessionStorage is absent on
    // purpose -- it dies with the page, so there is nothing to undo.
    let seededLocalStorage = [];
    let seededStorageScope = null;
    let cdpSessionManager = null;
    // Use Map to track domains and their resource types for --adblock-rules or --dry-run
    const matchedDomains = (adblockRulesMode || siteConfig.adblock_rules || dryRunMode) ? new Map() : new Set();

    // Per-URL tracking of in-flight async nettools (dig/whois) handlers so we
    // can drain them BEFORE snapshotting matchedDomains into the result. The
    // previous fire-and-forget setImmediate pattern dropped late-completing
    // matches (handler resolved after formatRules had already run). Each
    // setImmediate-scheduled handler now registers a promise via
    // trackNetToolsHandler; drainPendingNetTools() awaits all of them with a
    // hard cap (TIMEOUTS.NETTOOLS_DRAIN_TIMEOUT) so a hung dig can't block.
    const pendingNetTools = [];
    const trackNetToolsHandler = (handlerFn) => {
      pendingNetTools.push(new Promise((resolve) => {
        setImmediate(async () => {
          try { await handlerFn(); } catch (_) { /* handler logs its own errors */ }
          finally { resolve(); }
        });
      }));
    };
    const drainPendingNetTools = async () => {
      if (pendingNetTools.length === 0) return;
      await Promise.race([
        Promise.all(pendingNetTools),
        // +DIG_RETRY_OVERHEAD_MS so an in-flight dig_retry_failed lookup can
        // finish and be captured; the race still resolves immediately once all
        // handlers complete, so the higher ceiling only costs time when a dig is
        // genuinely still retrying.
        fastTimeout(TIMEOUTS.NETTOOLS_DRAIN_TIMEOUT + DIG_RETRY_OVERHEAD_MS)
      ]);
    };

    // Local domain dedup scoped to THIS processUrl call only
    // Prevents cross-config contamination from the global domain cache
    const localDetectedDomains = new Set();
    const isLocallyDetected = (domain) => localDetectedDomains.has(domain);
    
    // Initialize dry run matches collection
    if (dryRunMode) {
      initializeDryRunCollections(matchedDomains);
    }
    const timeout = siteConfig.timeout || TIMEOUTS.DEFAULT_PAGE;

    if (!silentMode) console.log(`\n${messageColors.scanning('Scanning:')} ${currentUrl}`);

    // Track ALL domains that should be considered first-party (original + redirects)
    const firstPartyDomains = new Set();
    const originalRootDomain = safeGetDomain(currentUrl, false);
    if (originalRootDomain) {
      firstPartyDomains.add(originalRootDomain);
      if (forceDebug) {
        console.log(formatLogMessage('debug', `Initial first-party domain: ${originalRootDomain} for ${currentUrl}`));
      }
    } 

    // Track redirect domains to exclude from matching
    let redirectDomainsToExclude = [];
    
    // Track the effective current URL and final URL for first-party detection (updates after redirects)
    let effectiveCurrentUrl = currentUrl;
    let finalUrlAfterRedirect = null;

    // Enhanced error types for Puppeteer 23.x compatibility
    const CRITICAL_BROWSER_ERRORS = Object.freeze([
      'Protocol error',
      'Target closed',
      'Browser has been closed',
      'Browser protocol broken',
      'Browser process exited',
      'Browser disconnected'
    ]);

    // Popup-capture cleanup registry — declared outside the try so the
    // finally block (which is a separate lexical scope from try) can see
    // it. Populated by the capture_popups setup block if siteConfig
    // .capture_popups is true; iterated in finally to deregister the
    // browser 'targetcreated' listener and close any tracked popup pages.
    const popupCleanups = [];
    // Race-window guard: 'targetcreated' fires synchronously, but
    // onTargetCreated does an `await target.page()`. If a popup target
    // is created right as the per-URL try block winds down, the await
    // can resolve AFTER finally has already iterated popupCleanups —
    // leaving the popup unregistered for manual cleanup (it still gets
    // closed by its own 3s auto-close timer, but in the meantime its
    // request listener could capture matches into matchedDomains for a
    // URL that already "finished"). The flag is set in finally and
    // checked at the start of onTargetCreated to short-circuit late
    // events cleanly.
    let urlFinished = false;

    try {

      // --- Connect VPN if configured for this site ---
      if (siteConfig.vpn) {
        const vpnResult = await wgConnect(siteConfig, forceDebug);
        if (!vpnResult.success) {
          console.warn(formatLogMessage('warn', `${VPN_TAG} WireGuard failed for ${currentUrl}: ${vpnResult.error}`));
          return { url: currentUrl, rules: [], success: false, vpnFailed: true };
        }
        if (!silentMode) {
          const ipInfo = vpnResult.externalIP ? ` (${vpnResult.externalIP})` : '';
          console.log(formatLogMessage('info', `${VPN_TAG} WireGuard connected via ${vpnResult.interface}${ipInfo} for ${currentUrl}`));
        }
      } else if (siteConfig.openvpn) {
        const ovpnResult = await ovpnConnect(siteConfig, forceDebug);
        if (!ovpnResult.success) {
          console.warn(formatLogMessage('warn', `${VPN_TAG} OpenVPN failed for ${currentUrl}: ${ovpnResult.error}`));
          return { url: currentUrl, rules: [], success: false, vpnFailed: true };
        }
        if (!silentMode) {
          const ipInfo = ovpnResult.externalIP ? ` (${ovpnResult.externalIP})` : '';
          console.log(formatLogMessage('info', `${VPN_TAG} OpenVPN connected via ${ovpnResult.connection}${ipInfo} for ${currentUrl}`));
        }
      }

      // Check for Protocol timeout errors that indicate browser is broken
      if (browserInstance.process() && browserInstance.process().killed) {
        throw new Error('Browser process was killed - restart required');
      }
      page = await createPageWithTimeout(browserInstance, 30000);

      // Enhanced page validation for Puppeteer 23.x
      if (!page || page.isClosed()) {
        throw new Error('Failed to create valid page instance');
      }

      // Track page for realtime cleanup
      trackPageForRealtime(page);
      // Register with the idle-hang watchdog (force-closed if it goes
      // unresponsive while the whole scan has stalled).
      _inFlightPages.set(page, { url: currentUrl, unresponsiveStrikes: 0 });

      // Mark page as actively processing
      updatePageUsage(page, true);

      // Perform realtime cleanup if enabled
      if (siteConfig.window_cleanup === "realtime") {
        const threshold = typeof siteConfig.window_cleanup_threshold === 'number' 
          ? siteConfig.window_cleanup_threshold 
          : REALTIME_CLEANUP_THRESHOLD;
        
        // Calculate appropriate delay based on site configuration
        const siteDelay = siteConfig.delay || 4000;
        const hasCloudflareConfig = siteConfig.cloudflare_bypass || siteConfig.cloudflare_phish;
        const bufferTime = hasCloudflareConfig ? 23000 : REALTIME_CLEANUP_BUFFER_MS; // 23s for Cloudflare, 15s for normal
        const totalDelay = siteDelay + bufferTime;
        
        if (forceDebug && hasCloudflareConfig) {
          console.log(formatLogMessage('debug', `${REALTIME_CLEANUP_TAG} Using extended delay for Cloudflare site: ${totalDelay}ms (${siteDelay}ms + ${bufferTime}ms CF buffer)`));
        }
        
        const realtimeResult = await performRealtimeWindowCleanup(browserInstance, threshold, forceDebug, totalDelay);
        if (realtimeResult.success && realtimeResult.closedCount > 0 && forceDebug) {
          console.log(formatLogMessage('debug', `${REALTIME_CLEANUP_TAG} Cleaned ${realtimeResult.closedCount} old pages, ${realtimeResult.remainingPages} remaining`));
        }
      } 
    
      // Set aggressive timeouts for problematic operations
      // Optimized timeouts for Puppeteer 23.x responsiveness
      page.setDefaultTimeout(Math.min(timeout, TIMEOUTS.DEFAULT_PAGE_REDUCED));
      page.setDefaultNavigationTimeout(Math.min(timeout, TIMEOUTS.DEFAULT_NAVIGATION));
      // Aggressive timeouts prevent hanging in Puppeteer 23.x while maintaining speed
      
      // Only attach a console listener under --debug. Registering ANY 'console'
      // listener makes Puppeteer enable the CDP Runtime domain, which arms
      // console-based automation/DevTools traps (e.g. disable-devtool logs an
      // object with a getter and detects the inspector reading it → redirects
      // away). The body is a no-op without forceDebug, so attaching it
      // unconditionally armed that trap for zero benefit.
      if (forceDebug) {
        page.on('console', (msg) => {
          if (msg.type() === 'error') console.log(formatLogMessage('debug', `Console error: ${msg.text()}`));
        });
      }

      // Add page crash handler
      page.on('error', (err) => {
        if (forceDebug) console.log(formatLogMessage('debug', `Page crashed: ${err.message}`));
        // Don't throw here as it might cause hanging - let the timeout handle it
      });
      
      // Enhanced error handling for Puppeteer 23.x
      page.on('pageerror', (err) => {
        // Safe error message extraction for Puppeteer 23.x compatibility
        const getErrorMessage = (error) => {
          if (!error) return 'Unknown error';
          if (typeof error === 'string') return error;
          if (error.message) return error.message;
          if (error.toString && typeof error.toString === 'function') {
            try {
              return error.toString();
            } catch (toStringErr) {
              return 'Error object toString failed';
            }
          }
          return JSON.stringify(error) || 'Unparseable error object';
        };
        
        const errorMessage = getErrorMessage(err);
        
        // Handle specific service worker errors
        if (errorMessage.includes('ServiceWorker') || 
            errorMessage.includes('service worker') ||
            errorMessage.includes('TCPusher service worker') ||
            errorMessage.includes('failed to register')) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Service worker error suppressed: ${errorMessage}`));
          }
          // Don't propagate service worker errors
          return;
        }
        
        // Handle network-related service worker errors
        if (errorMessage.includes('TypeError: failed to register') ||
            errorMessage.includes('SecurityError') ||
            errorMessage.includes('The operation is insecure')) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Registration security error suppressed: ${errorMessage}`));
          }
          return;
        }
        
        // Log other page errors normally
        if (forceDebug) {
          console.log(formatLogMessage('debug', `Page JavaScript error: ${errorMessage}`));
        }
      });
      
      // Apply flowProxy timeouts if detection is enabled
      if (flowproxyDetection) {
        // Apply the configured values as configured. These previously ran
        // through Math.min against nwss's own reduced defaults -- and against
        // the CROSSED constants, pairing the page timeout with
        // DEFAULT_NAVIGATION (25000) and the nav timeout with DEFAULT_PAGE
        // (35000) -- so both documented 45000 defaults were capped and
        // raising either option above its cap did nothing at all. That
        // inverted the point of the options: they exist because protection
        // pages are slow, and the block above has already set the fast-failure
        // ceilings (min(timeout, 15000) / min(timeout, 25000)) that these are
        // meant to lift. No clamp replaces it: the blast radius is small and
        // known. Every goto/reload in this file passes an explicit timeout
        // (<= min(timeout, 15000)), so the default NAVIGATION timeout is not
        // read by anything today; the default PAGE timeout has exactly one
        // implicit consumer in the repo, lib/cloudflare.js's page.click(selector),
        // and a value large enough to matter there is the user's own config
        // choice. getFlowProxyTimeouts rejects zero/negative/non-numeric.
        const flowproxyTimeouts = getFlowProxyTimeouts(siteConfig);
        page.setDefaultTimeout(flowproxyTimeouts.pageTimeout);
        page.setDefaultNavigationTimeout(flowproxyTimeouts.navigationTimeout);
        // Attach the response/header listener BEFORE navigation so the
        // document response's own headers (Server, Set-Cookie, X-FlowProxy-*,
        // etc.) are observed. The listener accumulates state in a WeakMap
        // keyed by page; analyzeFlowProxyProtection reads from it later.
        attachFlowProxyHeaderListener(page);
        if (forceDebug) {
          // Reports what was handed to puppeteer. Before the clamp above was
          // removed this line printed the requested values while smaller ones
          // were applied -- "page: 45000ms" for a page that actually got 25000.
          console.log(formatLogMessage('debug', `Applied flowProxy timeouts - page: ${flowproxyTimeouts.pageTimeout}ms, nav: ${flowproxyTimeouts.navigationTimeout}ms (replacing ${Math.min(timeout, TIMEOUTS.DEFAULT_PAGE_REDUCED)}ms / ${Math.min(timeout, TIMEOUTS.DEFAULT_NAVIGATION)}ms)`));
        }
      }

      // Fetch/XHR interception, injected before the page's own scripts run.
      // Opt-in via siteConfig.evaluateOnNewDocument or --eval-on-doc; lives in
      // lib/eval-on-doc.js with its three injection strategies and their timeouts.
      const evalOnDocResult = await installFetchXhrInterception(page, {
        siteConfig,
        currentUrl,
        browserInstance,
        globalEvalOnDoc,
        forceDebug
      });

      // Reload-loop reporting, on the same opt-in the injection uses -- it was
      // part of that injected script until it turned out it could never have
      // worked (location.reload is [[Unforgeable]]). Observation only: it warns
      // and leaves the page alone. `reload: N` is passed through so the scan's own
      // reloads cannot trigger it. Detached in the finally with the page.
      if (evalOnDocResult.requested) {
        reloadLoopWatch = watchForReloadLoop(page, {
          currentUrl,
          expectedLoads: Math.max(1, parseInt(siteConfig.reload, 10) || 1)
        });
      }

      // CSS element blocking (siteConfig.css_blocked), in lib/css-blocking.js.
      // The selector list is kept here because the runtime fallback below reuses it.
      const cssBlockedSelectors = getCssBlockedSelectors(siteConfig);
      await injectCssBlocking(page, cssBlockedSelectors, { currentUrl, forceDebug });

      // --- Per-Page CDP Setup ---
      
      try {
        cdpSessionManager = await createCDPSession(page, currentUrl, {
          enableCDP,
          siteSpecificCDP: shouldEnableCDPForThisUrl,
          forceDebug,
          silentMode   // --silent suppresses the "CDP requested but --debug off" notice
        });
      } catch (cdpErr) {
        if (cdpErr.message.includes('Browser protocol broken')) {
          throw cdpErr; // Re-throw critical browser errors
        }
        // Non-critical CDP errors are already handled in the module
        cdpSessionManager = { session: null, cleanup: async () => {} };
      }
      // --- End of Per-Page CDP Setup ---

      // Protected request interception setup with timeout
      try {
        // Use timeout-protected request interception setup
        await setRequestInterceptionWithTimeout(page, 15000);
        
        if (forceDebug) {
          console.log(formatLogMessage('debug', `Request interception enabled successfully for ${currentUrl}`));
        }
      } catch (networkErr) {
        if (networkErr.message.includes('CRITICAL_NETWORK_ERROR') || 
            networkErr.message.includes('CRITICAL_BROWSER_ERROR') ||
            networkErr.message.includes('ProtocolError') ||
            networkErr.message.includes('timed out') || 
            networkErr.message.includes('Network.enable') || 
            networkErr.message.includes('timeout')) {
          console.warn(formatLogMessage('warn', `Request interception setup failed for ${currentUrl}: ${networkErr.message} - triggering browser restart`));
          return { 
            url: currentUrl, 
            rules: [], 
            success: false, 
            needsImmediateRestart: true,
            error: 'Request interception timeout - browser restart required'
          };
        }
        throw networkErr; // Re-throw other errors
      }
	  
	  // Set up frame handling to suppress invalid URL errors
      setupFrameHandling(page, forceDebug);
	  
      if (siteConfig.clear_sitedata === true) {
        try {
          const clearResult = await clearSiteData(page, currentUrl, forceDebug);
          if (forceDebug) console.log(formatLogMessage('debug', `Cleared site data for ${currentUrl}`));
        } catch (clearErr) {
          if (forceDebug) console.log(formatLogMessage('debug', `${CLEAR_SITEDATA_TAG} Failed for ${currentUrl}: ${clearErr.message}`));
        }
      }

      // --- Seed cookies BEFORE navigation (siteConfig.cookies) ---
      // Deliberately after clear_sitedata: that wipes cookies, so seeding first
      // would throw them away. Sites that gate on a cookie read it during the
      // initial document load, so this has to land before page.goto().
      // Remember what was set: cookies live on the shared browser context, so
      // the finally below removes them to keep them inside THIS url entry.
      // retain:true claims them for this URL only. processUrl runs concurrently
      // on a SHARED browser context, so the finally must not delete a cookie
      // another in-flight URL is still using; the refcount decides who actually
      // clears. The claim is registered INSIDE the seed, before the browser
      // round trip -- claiming out here afterwards lost a race with a
      // concurrent teardown; see lib/cookies.js's retainSeeded().
      seededCookies = (await applySiteCookies(page, siteConfig, currentUrl, forceDebug, true, true)).cookies || [];

      // --- Seed Web Storage BEFORE navigation (local_storage/session_storage) ---
      // Installs an evaluateOnNewDocument hook rather than writing storage
      // directly: storage is only reachable from a document on the origin, so it
      // cannot be planted on the context the way a cookie can. The hook runs
      // before the page's own scripts on every document, so reload/forcereload
      // need no re-seed -- unlike cookies, which clear_sitedata wipes.
      {
        // retain:true claims the localStorage keys for this URL only; the
        // refcount decides who actually clears them, since concurrent same-host
        // URLs share them. Claimed inside the seed, ahead of the round trip,
        // for the same reason the cookie seed is.
        const seeded = await applySiteStorage(page, siteConfig, currentUrl, forceDebug, true, true);
        seededLocalStorage = seeded.localItems || [];
        seededStorageScope = seeded.scope || null;
      }

      // --- Apply proxy authentication if configured ---
      if (needsProxy(siteConfig)) {
        await applyProxyAuth(page, siteConfig, forceDebug);
      }

      // --- Apply all fingerprint spoofing (user agent, Brave, fingerprint protection) ---
      // Skip for an external stealth browser — its built-in fingerprinting
      // conflicts with our injection, and two layers claiming different GPUs,
      // canvases or UAs is the one-property contradiction a detector reads as
      // a tell. See externalStealth at the top of this file.
      try {
        if (!externalStealth) {
          await applyAllFingerprintSpoofing(page, siteConfig, forceDebug, currentUrl);
        } else if (forceDebug) {
          console.log(formatLogMessage('debug', `Skipping fingerprint injection — ${useCloak ? 'CloakBrowser' : 'Obscura'} provides built-in stealth`));
        }

        // Neutralize the Fullscreen API before any page script runs so a
        // site can't force the real browser window fullscreen in --headful
        // (or trip an anti-bot check that reads document.fullscreenElement).
        // requestFullscreen is stubbed to a resolved no-op — which is also
        // how browsers already behave when it's called without a user
        // gesture, so this looks normal, not automated. fullscreenElement
        // stays null naturally since we never enter fullscreen.
        if (!allowFullscreen) {
          try {
            await page.evaluateOnNewDocument(() => {
              const noop = function () { return Promise.resolve(); };
              const legacyNoop = function () {};
              try { Element.prototype.requestFullscreen = noop; } catch (_) {}
              try { Element.prototype.webkitRequestFullscreen = legacyNoop; } catch (_) {}
              try { Element.prototype.webkitRequestFullScreen = legacyNoop; } catch (_) {}
              try { Element.prototype.mozRequestFullScreen = legacyNoop; } catch (_) {}
              try { Element.prototype.msRequestFullscreen = legacyNoop; } catch (_) {}
            });
          } catch (fsErr) {
            if (forceDebug) console.log(formatLogMessage('debug', `Fullscreen neutralization injection failed: ${fsErr.message}`));
          }
        }
        
        // Client Hints protection for Chrome user agents (skipped for an
        // external stealth browser — it sets its own, and these headers derive
        // from CHROME_BUILD, which would then contradict the real engine)
        if (!externalStealth && siteConfig.userAgent && siteConfig.userAgent.toLowerCase().includes('chrome')) {
          const userAgentKey = siteConfig.userAgent.toLowerCase();

          // Derive the Chrome major version from the SAME UA string the
          // browser actually sends (USER_AGENT_COLLECTIONS, via
          // page.setUserAgent in applyUserAgentSpoofing) so Sec-CH-UA can
          // never drift out of sync with navigator.userAgent. The version
          // used to be hardcoded ('146') while the UA list moved to 148 —
          // a detector cross-checking UA vs Sec-CH-UA saw the mismatch.
          // The full-version hints carry the REAL build (major.0.BUILD) — the
          // reduced UA hides it, these reveal it. Build comes from
          // lib/fingerprint's CHROME_BUILD, the same source the JS
          // getHighEntropyValues spoof uses, so HTTP and JS can't disagree.
          const browserUa = USER_AGENT_COLLECTIONS.get(userAgentKey) || '';
          // Fall back to the 'chrome' collection entry rather than a literal:
          // this was hardcoded '150' and went stale the moment the spoof moved
          // to 151, which would have paired major 150 with CHROME_BUILD 7922.174
          // (a 151 build) -- an impossible version. Unreachable today, since the
          // block only runs for chrome UAs and those always match, but a stale
          // constant here fails silently if that guard ever changes.
          const chromeMajor = (browserUa.match(/Chrome\/(\d+)/) || [])[1]
            || ((USER_AGENT_COLLECTIONS.get('chrome') || '').match(/Chrome\/(\d+)/) || [])[1];
          const fullVer = `${chromeMajor}.0.${CHROME_BUILD}`;
          // platform / platformVersion / arch come from lib/fingerprint's
          // chromeClientHints -- the SAME object handed to the browser as
          // userAgentMetadata in applyUserAgentSpoofing. They were derived
          // separately here, each copy carrying a comment that it must match
          // the other, which is the arrangement that let the brand ORDER drift
          // between the headers and the JS. Fall back to this UA collection's
          // own entry if the site named a key we cannot resolve.
          const hints = chromeClientHints(browserUa || USER_AGENT_COLLECTIONS.get('chrome'));
          const platform = hints ? hints.platform : 'Windows';
          const platformVersion = hints ? hints.platformVersion : '19.0.0';
          const arch = hints ? hints.architecture : 'x86';

          const chHeaders = {
            // Brand list order + grease match real Chrome of this major exactly
            // (deterministic GREASE). For major 154 the order is Chromium,
            // Google Chrome, <grease> — same order/grease/version the JS brands
            // spoof uses (lib/fingerprint), so HTTP and JS agree. Recompute the
            // order when bumping the major (see CHROME_GREASE_* module header) --
            // for 157 it is <grease>, Google Chrome, Chromium, which is NOT 154's
            // order; both headers here and both JS lists had to move together.
            'Sec-CH-UA': `"${CHROME_GREASE_BRAND}";v="${CHROME_GREASE_VERSION}", "Google Chrome";v="${chromeMajor}", "Chromium";v="${chromeMajor}"`,
            'Sec-CH-UA-Platform': `"${platform}"`,
            'Sec-CH-UA-Platform-Version': `"${platformVersion}"`,
            'Sec-CH-UA-Mobile': '?0',
            'Sec-CH-UA-Arch': `"${arch}"`,
            'Sec-CH-UA-Bitness': '"64"',
            'Sec-CH-UA-WoW64': '?0',
            'Sec-CH-UA-Model': '""',
            'Sec-CH-UA-Full-Version': `"${fullVer}"`,
            'Sec-CH-UA-Full-Version-List': `"${CHROME_GREASE_BRAND}";v="${CHROME_GREASE_VERSION}.0.0.0", "Google Chrome";v="${fullVer}", "Chromium";v="${fullVer}"`,
            // Real Chrome (128+) sends this for desktop; pairs with the
            // formFactors value in fingerprint.js's getHighEntropyValues spoof.
            'Sec-CH-UA-Form-Factors': '"Desktop"'
          };
          // Sec-CH-Device-Memory must mirror the JS navigator.deviceMemory
          // override (8) so a server reading BOTH can't cross-check a mismatch.
          // That JS override lives in applyFingerprintProtection, so it only
          // runs when fingerprint_protection is set — gate the header the same
          // way. Without this gate, a userAgent-only site (no fp_protection)
          // would get JS deviceMemory = the real host RAM (e.g. 32) but HTTP
          // = 8, a fresh mismatch. With fp off we send neither and both sides
          // report the native value, which is also consistent. (RAM isn't
          // server-observable, so spoofing it down hides datacenter specs with
          // nothing external to contradict — unlike rtt, which we leave native.)
          if (siteConfig.fingerprint_protection) {
            chHeaders['Sec-CH-Device-Memory'] = '8';
          }
          await page.setExtraHTTPHeaders(chHeaders);
        } else if (!externalStealth && siteConfig.userAgent &&
            siteConfig.userAgent.toLowerCase().startsWith('firefox')) {
          // Accept-Language for the Gecko families, set at the HTTP layer so
          // EVERY request carries it -- document, subresources and fetch()
          // alike. Firefox sends ";q=0.5" where Chromium sends ";q=0.9", and
          // the engine underneath is always Chromium, so without this a
          // firefox* spoof contradicted its own UA on every request. A
          // fetch()-only JS wrapper in lib/fingerprint.js used to cover the
          // one case: measured, that left the document, the image and the
          // script on q=0.9 while the single fetch() sent q=0.5, so the only
          // request matching the UA disagreed with its own page. One header in
          // one place replaces it, and Firefox runs carry one less patched
          // global. Chrome and Safari are left alone: q=0.9 is already right
          // for both, so the engine's own value needs no help.
          await page.setExtraHTTPHeaders({
            'Accept-Language': acceptLanguageFor(USER_AGENT_COLLECTIONS.get(siteConfig.userAgent.toLowerCase()))
          });
        }
      } catch (fingerprintErr) {
        if (fingerprintErr.message.includes('Session closed') || 
            fingerprintErr.message.includes('Protocol error') ||
            fingerprintErr.message.includes('addScriptToEvaluateOnNewDocument')) {
          console.warn(`[fingerprint protection failed] ${currentUrl}: ${fingerprintErr.message}`);
        } else {
          throw fingerprintErr;
        }
      }

      const regexes = getCompiledRegexes(siteConfig.filterRegex);

      // output_regex (optional per-site): extract the rule body from each matched
      // URL via capture group 1 (or the whole match), so output becomes
      // ||<capture> (e.g. ||host/script/) instead of ||host^ — lets a stable
      // folder/file be blocked on a host that also serves legit content. Compiled
      // silently here; config-load validation (validate_rules) warns on a bad
      // pattern, so a throw here just disables the feature for this site.
      // Reuse the memoized regex compiler (same cache as filterRegex) so the
      // pattern compiles once per unique source, not once per URL. try/catch
      // because getCompiledRegex throws on a bad pattern — config-load
      // validation already warned; a throw here just disables the feature.
      let outputRegex = null;
      if (siteConfig.output_regex) {
        try { outputRegex = getCompiledRegexes(siteConfig.output_regex)[0] || null; } catch (_) { outputRegex = null; }
      }

      // NEW: Get regex_and setting (defaults to false for backward compatibility)
      const useRegexAnd = siteConfig.regex_and === true;

   // Parse searchstring patterns using module
   const { searchStrings, searchStringsAnd, hasSearchString, hasSearchStringAnd } = parseSearchStrings(siteConfig.searchstring, siteConfig.searchstring_and);
   let useCurl = siteConfig.curl === true; // Use curl if enabled, regardless of searchstring (reassigned to false below if curl is unavailable)
   // Needs curl: true -- the only createGrepHandler call site is inside the
   // `if (useCurl)` block below, so grep without curl is inert (normalizeSiteConfig
   // warns). Reassigned to false below if the grep binary is unavailable.
   let useGrep = siteConfig.grep === true;

   // Get user agent for curl if needed
   let curlUserAgent = '';
   if (useCurl && siteConfig.userAgent) {
     curlUserAgent = USER_AGENT_COLLECTIONS.get(siteConfig.userAgent.toLowerCase()) || '';
   }

   if (useCurl && forceDebug) {
     console.log(formatLogMessage('debug', `Curl-based content analysis enabled for ${currentUrl}`));
   }

   if (useGrep && forceDebug) {
     console.log(formatLogMessage('debug', `Grep-based pattern matching enabled for ${currentUrl}${useCurl ? ' (with curl)' : ' (with response handler)'}`));
   }
   
   // Validate grep availability if needed
   if (useGrep && (hasSearchString || hasSearchStringAnd)) {
     const grepCheck = validateGrepAvailability();
     if (!grepCheck.isAvailable) {
       console.warn(formatLogMessage('warn', `Grep not available for ${currentUrl}: ${grepCheck.error}. Falling back to JavaScript search.`));
       useGrep = false;
     } else if (forceDebug) {
       console.log(formatLogMessage('debug', `Using grep: ${grepCheck.version}`));
     }
   }
   
   // Validate curl availability if needed
   if (useCurl) {
     const curlCheck = validateCurlAvailability();
     if (!curlCheck.isAvailable) {
       console.warn(formatLogMessage('warn', `Curl not available for ${currentUrl}: ${curlCheck.error}. Skipping curl-based analysis.`));
       useCurl = false;
     } else if (forceDebug) {
       console.log(formatLogMessage('debug', `Using curl: ${curlCheck.version}`));
     }
   }

   // Parse whois and dig terms
   const whoisTerms = siteConfig.whois && Array.isArray(siteConfig.whois) ? siteConfig.whois : null;
   const whoisOrTerms = siteConfig['whois-or'] && Array.isArray(siteConfig['whois-or']) ? siteConfig['whois-or'] : null;
   const whoisServer = siteConfig.whois_server || null; // Parse whois_server configuration
   const digTerms = siteConfig.dig && Array.isArray(siteConfig.dig) ? siteConfig.dig : null;
   const digOrTerms = siteConfig['dig-or'] && Array.isArray(siteConfig['dig-or']) ? siteConfig['dig-or'] : null;
   const digRecordType = siteConfig.digRecordType || 'A';
   const hasNetTools = whoisTerms || whoisOrTerms || digTerms || digOrTerms;
   
   // Validate nettools availability if needed
   if (hasNetTools) {
     if (whoisTerms || whoisOrTerms) {
       const whoisCheck = validateWhoisAvailability();
       if (!whoisCheck.isAvailable) {
         console.warn(formatLogMessage('warn', `Whois not available for ${currentUrl}: ${whoisCheck.error}. Skipping whois checks.`));
         siteConfig.whois = null; // Disable whois for this site
	 siteConfig['whois-or'] = null; // Disable whois-or for this site
       } else if (forceDebug) {
         console.log(formatLogMessage('debug', `Using whois: ${whoisCheck.version}`));
       }
     }
     
     if (digTerms || digOrTerms) {
       const digCheck = validateDigAvailability();
       if (!digCheck.isAvailable) {
         console.warn(formatLogMessage('warn', `Dig not available for ${currentUrl}: ${digCheck.error}. Skipping dig checks.`));
         siteConfig.dig = null; // Disable dig for this site
         siteConfig['dig-or'] = null; // Disable dig-or for this site
       } else if (forceDebug) {
         console.log(formatLogMessage('debug', `Using dig: ${digCheck.version}`));
       }
     }
   }

      if (siteConfig.verbose === 1 && siteConfig.filterRegex) {
        const patterns = Array.isArray(siteConfig.filterRegex) ? siteConfig.filterRegex : [siteConfig.filterRegex];
        console.log(formatLogMessage('info', `Regex patterns for ${currentUrl}:`));
        patterns.forEach((pattern, idx) => {
          console.log(`  [${idx + 1}] ${pattern}`);
        });
        if (useRegexAnd && patterns.length > 1) {
          console.log(formatLogMessage('info', `  Logic: AND (all patterns must match same URL)`));
        } else if (patterns.length > 1) {
          console.log(formatLogMessage('info', `  Logic: OR (any pattern can match)`));
        }
      }

   if (siteConfig.verbose === 1 && (hasSearchString || hasSearchStringAnd)) {
     console.log(formatLogMessage('info', `Search strings for ${currentUrl}:`));
     if (hasSearchString) {
       console.log(`  OR logic (any must match):`);
       searchStrings.forEach((searchStr, idx) => {
         console.log(`    [${idx + 1}] "${searchStr}"`);
       });
     }
     if (hasSearchStringAnd) {
       console.log(`  AND logic (all must match):`);
       searchStringsAnd.forEach((searchStr, idx) => {
         console.log(`    [${idx + 1}] "${searchStr}"`);
       });
     }
   }

   if (siteConfig.verbose === 1 && whoisServer) {
     if (forceDebug) {
       if (Array.isArray(whoisServer)) {
         console.log(formatLogMessage('info', `Whois servers for ${currentUrl} (randomized): [${whoisServer.join(', ')}]`));
       } else {
         console.log(formatLogMessage('info', `Whois server for ${currentUrl}: ${whoisServer}`));
       }
     }
   }

   if (siteConfig.verbose === 1 && whoisTerms) {
     if (forceDebug) console.log(formatLogMessage('info', `Whois terms for ${currentUrl}:`));
     whoisTerms.forEach((term, idx) => {
       if (forceDebug) console.log(`  [${idx + 1}] "${term}"`);
     });
   }

   if (siteConfig.verbose === 1 && whoisOrTerms) {
     if (forceDebug) console.log(formatLogMessage('info', `Whois-or terms for ${currentUrl}:`));
     whoisOrTerms.forEach((term, idx) => {
       if (forceDebug) console.log(`  [${idx + 1}] "${term}" (OR logic)`);
     });
   }  
 
   if (siteConfig.verbose === 1 && digTerms) {
     if (forceDebug) console.log(formatLogMessage('info', `Dig terms for ${currentUrl} (${digRecordType} records):`));
     digTerms.forEach((term, idx) => {
       if (forceDebug) console.log(`  [${idx + 1}] "${term}"`);
     });
   }
   
  if (siteConfig.verbose === 1 && digOrTerms) {
    if (forceDebug) console.log(formatLogMessage('info', `Dig-or terms for ${currentUrl} (${digRecordType} records):`));
    digOrTerms.forEach((term, idx) => {
      if (forceDebug) console.log(`  [${idx + 1}] "${term}" (OR logic)`);
    });
  }

      // Per-site blocked compile -- helper warns on bad patterns instead of
      // throwing out of processUrl and breaking that site's scan.
      const blockedRegexes = compilePatternList(`blocked (site: ${siteConfig.url || 'unknown'})`, siteConfig.blocked, getCompiledRegex);

      // Per-site escape hatch: disable_adblock turns off the two layers of
      // "global" ad-blocking for this URL — the adblock-rs filter-list engine
      // and the globalBlockedRegexes pattern list. Per-site siteConfig.blocked
      // is preserved (it's an explicit per-site choice, not "global" blocking).
      //
      // The use case: capture_popups + popunder/redirect chains. The global
      // adblock often aborts the exact requests that fire the popup or chain
      // to the tracker, defeating capture. Setting disable_adblock: true for
      // those specific URLs lets the chain play out naturally so the popup
      // request listener can observe the full hop sequence.
      const disableAdblock = siteConfig.disable_adblock === true;

      // Pre-build Set for O(1) resourceType lookups (fired per request)
      // A bare string is one type. normalizeSiteConfig() already coerces this at
      // scan startup; coercing here too means the consumer cannot silently fall
      // back to "no filtering" on any path that skipped normalisation. An EMPTY
      // string stays null (no filtering) rather than becoming a set containing
      // '', which no request's resourceType ever equals and which would
      // therefore match nothing at all.
      const declaredResourceTypes = typeof siteConfig.resourceTypes === 'string'
        ? (siteConfig.resourceTypes.length > 0 ? [siteConfig.resourceTypes] : null)
        : (Array.isArray(siteConfig.resourceTypes) ? siteConfig.resourceTypes : null);
      const allowedResourceTypesSet = declaredResourceTypes
        ? new Set(declaredResourceTypes)
        : null;

      // Combine site-specific with pre-compiled global blocked patterns.
      // When disable_adblock is true, globalBlockedRegexes is omitted so
      // only the per-site list applies.
      const allBlockedRegexes = disableAdblock
        ? blockedRegexes
        : (blockedRegexes.length > 0
            ? [...blockedRegexes, ...globalBlockedRegexes]
            : globalBlockedRegexes); // Avoid spread when no site-specific patterns

      if (disableAdblock && forceDebug) {
        const dropped = globalBlockedRegexes.length;
        const adblockNote = adblockEnabled && adblockMatcher ? ' + adblock-rs engine' : '';
        console.log(formatLogMessage('debug', `[adblock] disable_adblock=true for ${currentUrl} — skipping ${dropped} global blocked patterns${adblockNote} (site-level ${blockedRegexes.length} pattern(s) still apply)`));
      }

      /**
       * Helper function to add domain to matched collection
       * @param {string} domain - Domain to add
       * @param {string} fullSubdomain - Full subdomain for cache tracking
       * @param {string} resourceType - Resource type (for --adblock-rules mode)
       */
      function addMatchedDomain(domain, resourceType = null, fullSubdomain = null, matchedUrl = null) {
       // Use fullSubdomain for cache tracking if provided, otherwise fall back to domain
       const cacheKey = fullSubdomain || domain;
       // output_regex: derive the rule body from the matched URL. Capture group 1
       // (or the whole match) becomes the stored key, e.g. "host/script/", which
       // formatDomain emits as ||host/script/ for adblock and falls back to the
       // bare host for domain-only formats. All similarity / dedup / smart-cache
       // logic below still runs on the bare host (domain); only the final stored
       // key changes. The capture must contain both '/' and '.' (i.e. host+path),
       // otherwise we keep the host so a mis-written regex can't emit garbage.
       // Shared with the capture path (lib/har.js matchEntries) so the two cannot
       // drift: same regex, same host+path acceptance test, same fallback. See
       // outputKeyFromUrl for why a host-only capture falls back instead of
       // narrowing the host.
       const outputKey = outputKeyFromUrl(matchedUrl, outputRegex, domain);
       // Check if we should ignore similar domains
       const ignoreSimilarEnabled = siteConfig.ignore_similar !== undefined ? siteConfig.ignore_similar : ignore_similar;
       const similarityThreshold = siteConfig.ignore_similar_threshold || ignore_similar_threshold;
       const ignoreSimilarIgnoredDomains = siteConfig.ignore_similar_ignored_domains !== undefined ? siteConfig.ignore_similar_ignored_domains : ignore_similar_ignored_domains;
       
       // Use smart cache's similarity cache for performance (if cache is enabled)
       if (ignoreSimilarEnabled && smartCache) {
         const existingDomains = matchedDomains instanceof Map 
           ? Array.from(matchedDomains.keys()).filter(key => !['dryRunMatches', 'dryRunNetTools', 'dryRunSearchString'].includes(key))
           : Array.from(matchedDomains);
           
         // Check cached similarity scores first
         for (const existingDomain of existingDomains) {
           const cachedSimilarity = smartCache.getCachedSimilarity(domain, existingDomain);
           if (cachedSimilarity !== null && cachedSimilarity >= similarityThreshold) {
             if (forceDebug) {
               console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Used cached similarity: ${domain} ~= ${existingDomain} (${cachedSimilarity}%)`));
             }
             return; // Skip adding this domain
           }
           
           // If no cached similarity exists, calculate and cache it
           if (cachedSimilarity === null) {
             const similarity = calculateSimilarity(domain, existingDomain);
             if (smartCache && !ignoreCache) {
               smartCache.cacheSimilarity(domain, existingDomain, similarity);
             }
           }
         }
       }

       // Check smart cache first (if cache is enabled)
       const context = {
         filterRegex: siteConfig.filterRegex,
         searchString: siteConfig.searchstring,
         resourceType: resourceType
       };
       
       if (smartCache && smartCache.shouldSkipDomain(domain, context)) {
         if (forceDebug) {
           console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Skipping cached domain: ${domain}`));
         }
         return; // Skip adding this domain
       }

       if (ignoreSimilarEnabled) {
         const existingDomains = matchedDomains instanceof Map 
           ? Array.from(matchedDomains.keys()).filter(key => !['dryRunMatches', 'dryRunNetTools', 'dryRunSearchString'].includes(key))
           : Array.from(matchedDomains);
           
         const similarCheck = shouldIgnoreSimilarDomain(domain, existingDomains, {
           enabled: true,
           threshold: similarityThreshold,
           forceDebug
         });
         
         if (similarCheck.shouldIgnore) {
           if (forceDebug) {
             console.log(formatLogMessage('debug', `${IGNORE_SIMILAR_TAG} Skipping ${domain}: ${similarCheck.reason}`));
           }
           return; // Skip adding this domain
         }
       }

      // Check if domain is similar to any in ignoreDomains list
      if (ignoreSimilarIgnoredDomains && ignoreDomains && ignoreDomains.length > 0) {
        const ignoredSimilarCheck = shouldIgnoreSimilarDomain(domain, ignoreDomains, {
          enabled: true,
          threshold: similarityThreshold,
          forceDebug
        });
        
        if (ignoredSimilarCheck.shouldIgnore) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `${IGNORE_SIMILAR_IGNORED_DOMAINS_TAG} Skipping ${domain}: ${ignoredSimilarCheck.reason} (similar to ignoreDomains)`));
          }
          return; // Skip adding this domain
        }
      }

      // Count the full subdomain toward the end-of-scan unique-domain stat.
      // Debug-only: nothing else reads this set (see its declaration).
      if (forceDebug) detectedDomains.add(cacheKey);
      localDetectedDomains.add(cacheKey);
      
      // Also mark in smart cache with context (if cache is enabled)
      if (smartCache) {
  try {
    if (smartCache.markDomainProcessed) {
      safeMarkDomainProcessed(domain, context, { resourceType, fullSubdomain });
    } else {
      // Fallback: use shouldSkipDomain to indirectly cache
      smartCache.shouldSkipDomain(domain, context);
    }
  } catch (cacheErr) {
    if (forceDebug) {
      console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Error marking domain: ${cacheErr.message}`));
    }
  }
      }

        if (matchedDomains instanceof Map) {
          if (!matchedDomains.has(outputKey)) {
            matchedDomains.set(outputKey, new Set());
          }
          // Only add the specific resourceType that was matched, not all types for this domain
          if (resourceType) {
            matchedDomains.get(outputKey).add(resourceType);
          }
        } else {
          matchedDomains.add(outputKey);
        }
      }

      // === POPUP CAPTURE (opt-in via siteConfig.capture_popups: true) ===
      // Many ad networks fire popunders / new-tab opens (window.open, target=
      // "_blank") that navigate to trackers and disappear from view. Those
      // pages are SEPARATE Puppeteer targets — page.on('request', ...) on the
      // main page never sees their network traffic.
      //
      // IMPORTANT: modern Chromium blocks programmatic window.open() unless
      // it's triggered by a real user gesture. In practice that means
      // capture_popups only catches anything when the scanner is actually
      // clicking on the page — i.e., the site config also has
      // `interact: true` AND `interact_clicks: true`. Setting capture_popups
      // alone will register the listener but no popups will fire.
      //
      // When capture_popups is true, we attach a browser-level 'targetcreated'
      // listener for THIS URL only. New page targets whose opener-chain leads
      // back to our main page (within maxDepth levels) get a stripped-down
      // request listener — same regex/first-party/ignoreDomains filter as
      // the main handler, same addMatchedDomain() sink, same domain
      // detection cache, same nettools/similarity logic (all inherited via
      // addMatchedDomain). Cloudflare bypass, adblock-rs matching, curl/grep
      // content download, and request.abort() are intentionally skipped on
      // popups — they're observation-only.
      //
      // Each popup's request listener stays attached across in-window
      // navigations, so a single popup that redirects A -> B -> C captures
      // every hop. The capture window (default 5s, configurable per-site
      // via capture_popups_window_ms) is the wall-clock budget for that
      // chain — bump it for long redirect chains, lower it for high-popup-
      // rate sites where memory pressure matters more than chain coverage.
      const capturePopups = siteConfig.capture_popups === true;
      // Per-site overrides (with sane defaults). Parsed as numbers so config
      // values from JSON come through correctly; falsy / non-positive values
      // fall back to the default rather than silently disabling capture.
      const POPUP_MAX_DEPTH = (() => {
        const v = parseInt(siteConfig.capture_popups_max_depth, 10);
        return Number.isFinite(v) && v > 0 ? v : 4;
      })();
      const POPUP_CAPTURE_WINDOW_MS = (() => {
        const v = parseInt(siteConfig.capture_popups_window_ms, 10);
        return Number.isFinite(v) && v > 0 ? v : 5000;
      })();
      // interact_popups: click inside captured popups so they cascade to their
      // next ad/redirect (requires capture_popups — no popups exist otherwise).
      // Light pass; the request listener catches whatever the clicks surface.
      const interactPopups = capturePopups && siteConfig.interact_popups === true;
      const POPUP_INTERACT_CLICKS = 3; // enough to fire popunder/redirect SDKs (incl. SDKs that suppress the 1st/2nd click as warmup) without runaway cascades

      // $popup patterns as capture signal. Neither engine can BLOCK a $popup
      // rule (adblock-rs drops them; lib/adblock.js skips them because treating
      // them as ordinary network rules over-blocks), but most of easylist's
      // popup patterns appear nowhere else in the list, so as a set they are a
      // catalogue of known popunder endpoints -- and a URL a popup navigated to
      // that matches one is precisely the finding capture_popups is looking for.
      // Built from the same lists as the blocker, but independently of which
      // engine was selected: rust is the auto-selected default and exposes no
      // rule buckets, so hanging this off the matcher would leave it dead on
      // most runs.
      //
      // Unaffected by per-site disable_adblock: that exists to stop the blocker
      // aborting requests during popup/redirect-chain capture, and this never
      // aborts anything -- it only reads the same lists.
      //
      // capture_popups_signal promotes a hit to a real capture (routed through
      // the same regex-match path, so ignoreDomains / party gates / whois+dig
      // validation all still apply). Default off: these rules come from a
      // third-party list, and a popunder rule on an otherwise-legitimate host
      // would put that host in generated output without the site's filterRegex
      // ever asking for it. Off, hits are still counted and logged.
      const popupSignalCaptures = siteConfig.capture_popups_signal === true;
      // The patterns come from the --block-ads lists, so without them the
      // setting silently does nothing at all -- say so rather than let someone
      // conclude their site simply has no popunders. Once per scan, not per URL.
      if (popupSignalCaptures && adblockRulesFiles.length === 0 && !popupSignalNoListsWarned) {
        popupSignalNoListsWarned = true;
        console.log(formatLogMessage('warn', `${POPUP_TAG} capture_popups_signal is set but no filter lists are loaded — pass --block-ads=<list> (the popunder patterns come from those lists); the setting has no effect`));
      }
      if (capturePopups && adblockEnabled && !popupSignalMatcher && !popupSignalBuildFailed && adblockRulesFiles.length > 0) {
        // Synchronous, so concurrent processUrl calls cannot interleave between
        // the null check above and the assignment -- no double build, no lock.
        try {
          popupSignalMatcher = adblockJs.createPopupSignalMatcher(adblockRulesFiles);
          if (forceDebug) {
            console.log(formatLogMessage('debug', `${POPUP_TAG} $popup signal: ${popupSignalMatcher.size} popunder pattern(s) loaded (${popupSignalMatcher.domainEntries} exact-domain, ${popupSignalMatcher.scanEntries} path/regex) — ${popupSignalCaptures ? 'hits COUNT as matches (capture_popups_signal)' : 'report-only; set capture_popups_signal: true to capture them'}`));
          }
        } catch (err) {
          // Signal is a nice-to-have; a scan must not die because a list moved.
          popupSignalBuildFailed = true;
          console.log(formatLogMessage('warn', `${POPUP_TAG} $popup signal unavailable (${err.message}); continuing without it`));
        }
      }

      if (capturePopups && forceDebug) {
        // One-time setup-time warning if the click prerequisite isn't met.
        // Without clicks, capture_popups is a no-op in practice. Previous
        // version blamed `interact_clicks` for both missing-piece cases — but
        // when the actual culprit is `interact: 1` (number, silently disabled
        // by strict `=== true`), the message misled users into debugging
        // interact_clicks while the real problem was interact itself.
        // (normalizeSiteConfig now coerces interact: 1 → true with a warning,
        // so by the time we get here both should be booleans — but keep the
        // diagnostic accurate for the truly-missing case.)
        const hasClickElements = Array.isArray(siteConfig.click_elements) && siteConfig.click_elements.length > 0;
        const interactOn = siteConfig.interact === true;
        const clicksOn = siteConfig.interact_clicks === true;
        if (hasClickElements && (!interactOn || !clicksOn)) {
          // click_elements fires its own trusted gesture clicks, so popups it
          // triggers capture regardless of interact/interact_clicks. Don't warn
          // "no clicks fire" — surface the random-click coverage gap instead.
          console.log(formatLogMessage('debug', `[popup] capture_popups: click_elements supplies targeted gesture clicks (popups they trigger WILL capture). interact=${interactOn}, interact_clicks=${clicksOn} — enable both for random content-zone click coverage of overlay popunders too`));
        } else if (!interactOn && !clicksOn) {
          console.log(formatLogMessage('debug', `[popup] capture_popups is enabled but neither 'interact' nor 'interact_clicks' is — set BOTH to true to fire user-gesture clicks; without them, only popups opened via in-page redirects (or click_elements) will capture`));
        } else if (!interactOn) {
          console.log(formatLogMessage('debug', `[popup] capture_popups is enabled but 'interact' is not — set interact: true to enable the interaction loop (interact_clicks is already set); without it, no random fake clicks fire`));
        } else if (!clicksOn) {
          console.log(formatLogMessage('debug', `[popup] capture_popups is enabled but 'interact_clicks' is not — set interact_clicks: true to enable element-targeted clicks; without it, only random content-zone clicks fire and may miss overlay-based popunders`));
        }
        console.log(formatLogMessage('debug', `[popup] capture_popups settings: maxDepth=${POPUP_MAX_DEPTH}, windowMs=${POPUP_CAPTURE_WINDOW_MS}`));
      }
      if (!capturePopups && siteConfig.capture_popups_signal === true && forceDebug) {
        // $popup patterns are only ever matched against URLs surfaced from a
        // popup, so with no popup capture there is nothing to match them against.
        console.log(formatLogMessage('debug', `${POPUP_TAG} capture_popups_signal is set but 'capture_popups' is not — the popunder patterns are only matched against popup URLs, so nothing will be evaluated`));
      }

      if (capturePopups) {
        const mainTarget = page.target();

        // Walk target.opener() chain to find depth relative to mainTarget.
        // Returns 0 if the target isn't a descendant of mainTarget at all,
        // 1 for a direct popup of the main page, 2 for popup-of-popup, etc.
        const getPopupDepth = (target) => {
          let depth = 0;
          let cur = target.opener();
          while (cur && depth <= POPUP_MAX_DEPTH + 1) {
            depth++;
            if (cur === mainTarget) return depth;
            cur = cur.opener();
          }
          return 0;
        };

        // Attach observation-only request listener to a popup page. No
        // setRequestInterception(true) — page.on('request') fires for every
        // request regardless of interception state, and we don't need to
        // block anything on popups.
        // Evaluate ANY URL surfaced from a popup (the popup's own navigation URL
        // OR an in-popup request) against the same filter pipeline the main-page
        // request handler uses. Factored out so:
        //   1. attachPopupRequestCapture's `popupPage.on('request', ...)` calls
        //      this once per in-popup request (with the request's resourceType).
        //   2. onTargetCreated calls this once with `target.url()` and resourceType
        //      'document' BEFORE attaching the request listener — catches the
        //      popup's navigation URL itself, which fires before our listener can
        //      attach (targetcreated → page resolve → attach is async, and the
        //      browser dispatches the navigation immediately on window.open).
        //      Without #2, popunder destinations whose own URL contains the
        //      filterRegex pattern (e.g. AdsCore campaign URLs with &campaign=)
        //      were seen-but-not-evaluated.
        const evaluatePopupUrl = (checkedUrl, depth, resourceType) => {
          try {
            if (!checkedUrl || checkedUrl === 'about:blank') return;
            let fullSubdomain = '';
            let checkedRootDomain = '';
            try {
              const parsedUrl = new URL(checkedUrl);
              fullSubdomain = parsedUrl.hostname;
              checkedRootDomain = rootDomainForHost(fullSubdomain);
            } catch (_) { return; }
            if (!checkedRootDomain) return;

            // ignoreDomainsByUrl — if any pattern matches this popup URL,
            // mark the root domain as ignored for the rest of the scan
            // (main page + all popups). Mirrors the main handler so a
            // tracker URL surfaced via popup chain has the same dampening
            // effect as one surfaced on the main page.
            if (_ignoreDomainsByUrlRegexes.length > 0 && !_dynamicallyIgnoredDomains.has(checkedRootDomain)) {
              for (let i = 0; i < _ignoreDomainsByUrlRegexes.length; i++) {
                if (_ignoreDomainsByUrlRegexes[i].test(checkedUrl)) {
                  _dynamicallyIgnoredDomains.add(checkedRootDomain);
                  if (forceDebug) {
                    console.log(formatLogMessage('debug', `${IGNORE_DOMAINS_BY_URL_TAG} ${checkedRootDomain} ignored — matched pattern: ${_ignoreDomainsByUrlRegexes[i].source} (from popup depth=${depth})`));
                  }
                  break;
                }
              }
            }

            // blockDomainsByUrl trigger — symmetric to ignoreDomainsByUrl
            // above; populating the dynamic block Set from popup URLs lets
            // tracker URLs surfaced via popup chains poison their root
            // domain for the rest of the scan just like main-page hits do.
            if (_blockDomainsByUrlRegexes.length > 0 && !_dynamicallyBlockedDomains.has(checkedRootDomain)) {
              for (let i = 0; i < _blockDomainsByUrlRegexes.length; i++) {
                if (_blockDomainsByUrlRegexes[i].test(checkedUrl)) {
                  _dynamicallyBlockedDomains.add(checkedRootDomain);
                  if (forceDebug) {
                    console.log(formatLogMessage('debug', `${BLOCK_DOMAINS_BY_URL_TAG} ${checkedRootDomain} blocked — matched pattern: ${_blockDomainsByUrlRegexes[i].source} (from popup depth=${depth})`));
                  }
                  break;
                }
              }
            }

            // ignoreDomains gate (global; matchesIgnoreDomain also short-
            // circuits on _dynamicallyIgnoredDomains, so a domain we just
            // added above will be caught here on the same request).
            if (matchesIgnoreDomain(checkedRootDomain, ignoreDomains)) return;

            // Dynamic-block gate for popup requests — early return on
            // matched root or any parent (parent-walk in
            // matchesDynamicBlock). Popups don't have a request object
            // available here, so we just return rather than abort; the
            // popup-request observer treats this as "don't process".
            if (matchesDynamicBlock(checkedRootDomain)) return;

            // First-party / third-party gate (popup belongs to the main URL's
            // domain group — its OWN URL doesn't redefine first-party).
            const isFirstParty = firstPartyDomains.has(checkedRootDomain);
            if (siteConfig.firstParty === false && isFirstParty) return;
            if (siteConfig.thirdParty === false && !isFirstParty) return;

            // Regex match against the site's filterRegex list
            let regexMatched = false;
            for (const re of regexes) {
              if (re.test(checkedUrl)) {
                regexMatched = true;
                if (forceDebug) {
                  console.log(formatLogMessage('debug', `[popup depth=${depth}] Matched ${checkedRootDomain} via ${re} (${resourceType})`));
                }
                break;
              }
            }

            // Known popunder endpoint? Signal only -- popups are never aborted.
            // Checked after the ignore/party gates so an intentionally ignored
            // domain does not generate noise, and independently of regexMatched
            // so the tally reflects every popunder endpoint the scan reached,
            // including ones the site's own filterRegex already covers.
            let popupSignalRule = null;
            if (popupSignalMatcher) {
              // Its own try/catch, because the enclosing one swallows everything
              // and this is an OBSERVATIONAL step sitting in front of the capture.
              // Measured with a deliberately throwing matcher: the log showed the
              // popup URL matching the site's own filterRegex, then the signal
              // threw and the whole evaluation was discarded -- a real capture
              // lost to a feature that is not allowed to change outcomes.
              try {
                popupSignalRule = popupSignalMatcher.match(checkedUrl, currentUrl);
                if (popupSignalRule) {
                  _popupSignalHits.set(popupSignalRule, (_popupSignalHits.get(popupSignalRule) || 0) + 1);
                  if (forceDebug) {
                    console.log(formatLogMessage('debug', `${POPUP_TAG} [popup depth=${depth}] ${checkedRootDomain} matches known popunder pattern ${popupSignalRule} (${resourceType})${popupSignalCaptures ? '' : ' — signal only'}`));
                  }
                }
              } catch (signalErr) {
                // Once per run: a broken matcher would otherwise repeat this for
                // every popup URL in the scan.
                if (!popupSignalErrorWarned) {
                  popupSignalErrorWarned = true;
                  console.log(formatLogMessage('warn', `${POPUP_TAG} $popup signal evaluation failed (${signalErr.message}); popunder patterns are no longer being reported, capture is unaffected`));
                }
              }
            }

            if (!regexMatched && !(popupSignalCaptures && popupSignalRule)) return;

            // hasNetTools is the same flag the main handler uses (line ~2639).
            // When the site config carries whois/dig terms, regex match is
            // not sufficient by itself — the URL must ALSO pass the whois/
            // dig validation before it counts. Mirrors the main handler's
            // behavior so 'capture popup domains that match regex/dig/whois'
            // means the same thing for popups as for the main page.
            if (hasNetTools) {
              const popupNetToolsHandler = createNetToolsHandler({
                logWrite: bufferedLogWrite,   // share nwss's 2s log batch so these lines stay in write order
                whoisTerms, whoisOrTerms,
                processedWhoisDomains: globalProcessedWhoisDomains,
                processedDigDomains: globalProcessedDigDomains,
                whoisDelay: siteConfig.whois_delay !== undefined ? siteConfig.whois_delay : whois_delay,
                whoisServer,
                whoisServerMode: siteConfig.whois_server_mode || whois_server_mode,
                debugLogFile,
                digTerms, digOrTerms, digRecordType,
                digSubdomain: siteConfig.dig_subdomain === true,
                dryRunCallback: dryRunMode ? createEnhancedDryRunCallback(matchedDomains, forceDebug) : null,
                matchedDomains, addMatchedDomain,
                isDomainAlreadyDetected: isLocallyDetected,
                onWhoisResult: smartCache ? (domain, result) => smartCache.cacheNetTools(domain, 'whois', result) : undefined,
                onDigResult: smartCache ? (domain, result, recordType) => smartCache.cacheNetTools(domain, 'dig', result, recordType) : undefined,
                cachedWhois: smartCache ? smartCache.getCachedNetTools(checkedRootDomain, 'whois') : null,
                cachedDig: smartCache ? smartCache.getCachedNetTools(checkedRootDomain, 'dig', digRecordType) : null,
                currentUrl, getRootDomain, siteConfig, dumpUrls, matchedUrlsLogFile, forceDebug, fs,
                ignoreDomains, matchesIgnoreDomain
              });
              trackNetToolsHandler(() => popupNetToolsHandler(checkedRootDomain, fullSubdomain));
            } else {
              // No nettools required — regex match alone counts.
              addMatchedDomain(checkedRootDomain, resourceType, fullSubdomain, checkedUrl);
            }
          } catch (_) { /* observation-only — never let a popup error escape */ }
        };

        // Thin wrapper around evaluatePopupUrl for the per-request listener.
        // Under forceDebug also attach framenavigated + close listeners so
        // the popup's full lifecycle (initial nav URL, mid-popup navigations,
        // close) is visible in logs. Useful when investigating "I saw a
        // Chrome window flash on screen" — the framenavigated transitions
        // tell you what URL the window was showing and for how long.
        const attachPopupRequestCapture = (popupPage, depth) => {
          popupPage.on('request', (request) => {
            evaluatePopupUrl(request.url(), depth, request.resourceType());
          });
          if (forceDebug) {
            try {
              popupPage.on('framenavigated', (frame) => {
                try {
                  if (frame !== popupPage.mainFrame()) return; // main frame only
                  console.log(formatLogMessage('debug', `[popup depth=${depth}] framenavigated → ${frame.url() || 'about:blank'}`));
                } catch (_) {}
              });
              popupPage.on('close', () => {
                try {
                  const lastUrl = popupPage.url ? popupPage.url() : '(unknown)';
                  console.log(formatLogMessage('debug', `[popup depth=${depth}] close (last URL: ${lastUrl})`));
                } catch (_) {}
              });
              popupPage.on('pageerror', (err) => {
                try { console.log(formatLogMessage('debug', `[popup depth=${depth}] pageerror: ${err.message}`)); } catch (_) {}
              });
            } catch (_) { /* listener attach errors aren't fatal */ }
          }
        };

        const onTargetCreated = async (target) => {
          // Log EVERY targetcreated event under forceDebug so callers can see
          // the full set of targets Chromium creates during the scan — not
          // just the ones we capture. Useful when investigating "is that
          // Chrome window I saw from a popup or from somewhere else?" — if
          // a window opens but no targetcreated fires, it's not ours. If a
          // targetcreated fires for type=page but we skip-and-explain below,
          // the user knows why we ignored it. Captures the FULL diagnostic
          // surface, no behavior change.
          let _tType, _tUrl;
          if (forceDebug) {
            try {
              _tType = target.type();
              _tUrl = target.url() || 'about:blank';
              console.log(formatLogMessage('debug', `[popup] targetcreated: type=${_tType} url=${_tUrl}`));
            } catch (_) {}
          }

          // Short-circuit guard: if finally has already started, don't attach
          // a request listener whose closure would outlive its meaningful
          // scope. The race is narrow (a targetcreated firing while we're
          // mid-await on target.page() across the finally boundary), but
          // without this guard a late popup could push matches into
          // matchedDomains for a URL whose processing has already returned.
          if (urlFinished) {
            if (forceDebug) console.log(formatLogMessage('debug', `[popup] skipping: urlFinished=true (scan teardown in progress)`));
            return;
          }
          if (target.type() !== 'page') {
            if (forceDebug) console.log(formatLogMessage('debug', `[popup] skipping: non-page target type=${target.type()} (workers/service-workers/etc are not popunder candidates)`));
            return;
          }
          const depth = getPopupDepth(target);
          if (depth < 1) {
            if (forceDebug) console.log(formatLogMessage('debug', `[popup] skipping: depth=0 — target not in opener chain of main page (likely a new browser tab opened independently, not a popunder from our scan)`));
            return; // Not one of ours
          }
          if (depth > POPUP_MAX_DEPTH) {
            if (forceDebug) {
              console.log(formatLogMessage('debug', `[popup] Skipping depth-${depth} popup (max=${POPUP_MAX_DEPTH}): ${target.url() || 'about:blank'}`));
            }
            return;
          }

          let popupPage;
          try { popupPage = await target.page(); } catch (_) { return; }
          if (!popupPage) {
            if (forceDebug) console.log(formatLogMessage('debug', `[popup depth=${depth}] target.page() returned null — popup not accessible as a Page object`));
            return;
          }
          // Re-check after the await — the per-URL finally may have flipped
          // the flag while target.page() was resolving.
          if (urlFinished) {
            try { if (!popupPage.isClosed()) popupPage.close().catch(() => {}); } catch (_) {}
            return;
          }

          if (forceDebug) {
            console.log(formatLogMessage('debug', `[popup depth=${depth}] Capturing popup: ${target.url() || 'about:blank'}`));
            // Window dimensions are useful for the "is the popup visible on
            // my screen?" question — a popup with non-zero viewport in a
            // headless=new launch shouldn't be visible but on some display
            // servers (WSLg, X11) it can briefly flash on screen. Log the
            // viewport so callers can correlate with what they saw.
            try {
              const vp = popupPage.viewport();
              if (vp) console.log(formatLogMessage('debug', `[popup depth=${depth}] viewport: ${vp.width}x${vp.height}`));
            } catch (_) {}
          }

          // Evaluate the popup's own navigation URL against the same filter
          // pipeline used for in-popup requests. Required because targetcreated
          // → target.page() → on('request', ...) is async, and the browser
          // dispatches the popup's navigation request immediately on window.open
          // — by the time the listener attaches below, the navigation request
          // has already fired and won't be re-emitted. resourceType 'document'
          // mirrors what Chrome would emit for a top-level navigation request.
          // Without this call, AdsCore-style popunder destinations (URL contains
          // &campaign=, &v=, etc) were seen-but-not-evaluated: the popup was
          // logged but its domain never matched the filter regex, so it never
          // became a rule. Only secondary in-popup requests (tracking pixels,
          // sub-resources) ever got tested against the regex.
          evaluatePopupUrl(target.url(), depth, 'document');

          attachPopupRequestCapture(popupPage, depth);

          // interact_popups: click inside the popup so it can cascade to its next
          // ad/redirect — popunder/redirect SDKs fire on a document-level click,
          // and a captured-but-unclicked popup only ever shows its landing URL.
          // Light pass (POPUP_INTERACT_CLICKS random content-zone clicks), only
          // on popups shallower than max depth so a clicked popup's spawned child
          // (depth+1) is still within the capture depth. Fire-and-forget: it must
          // not block onTargetCreated, and the popup may close/navigate mid-click
          // (performContentClicks no-ops on a closed page). The request listener
          // above captures whatever the clicks surface; the close timer bounds it.
          if (interactPopups && depth < POPUP_MAX_DEPTH && !popupPage.isClosed()) {
            if (forceDebug) console.log(formatLogMessage('debug', `[popup depth=${depth}] interact_popups: ${POPUP_INTERACT_CLICKS} content click(s)`));
            performContentClicks(popupPage, {
              clicks: POPUP_INTERACT_CLICKS,
              forceDebug,
              realistic: siteConfig.realistic_click === true,
            }).catch(() => {}); // popup is transient — non-fatal
          }

          // Auto-close after the capture window so popups don't pile up.
          const closeTimer = setTimeout(() => {
            try { if (!popupPage.isClosed()) popupPage.close().catch(() => {}); } catch (_) {}
          }, POPUP_CAPTURE_WINDOW_MS);
          if (typeof closeTimer.unref === 'function') closeTimer.unref();

          popupCleanups.push(() => {
            clearTimeout(closeTimer);
            try { if (!popupPage.isClosed()) popupPage.close().catch(() => {}); } catch (_) {}
          });
        };

        // Bind to browserInstance, NOT the shared `browser`. They are the same
        // object at call time (processUrl is only ever passed the live browser),
        // but a restart reassigns `browser` mid-call for any task still in
        // flight -- a batch-timeout orphan (the Promise.all keeps running) or a
        // grace-timeout orphan that was deliberately abandoned. Using the shared
        // ref there attached the listener to the REPLACEMENT browser while this
        // URL's page lived on the old one, and an intervening second restart
        // made off() miss the browser on() had used, leaking the listener.
        browserInstance.on('targetcreated', onTargetCreated);
        popupCleanups.push(() => {
          try { browserInstance.off('targetcreated', onTargetCreated); } catch (_) {}
        });
      }

      // --- page.on('request', ...) Handler: Core Network Request Logic ---
      // This handler is triggered for every network request made by the page.
      // It decides whether to allow, block, or process the request based on:
      // - First-party/third-party status and site configuration.
      // - URL matching against blocklists (`blockedRegexes`).
      // - URL matching against filter patterns (`regexes`) for domain extraction.
      // - Global `ignoreDomains` list.
      // Pre-compute values that are constant for this URL
      const simplifiedCurrentUrl = getRootDomain(currentUrl);

      page.on('request', request => {
        const checkedUrl = request.url();
        // Parse URL once, derive all domain variants from single parse
        let fullSubdomain = '';
        let checkedRootDomain = '';
        try {
          const parsedUrl = new URL(checkedUrl);
          fullSubdomain = parsedUrl.hostname;
          checkedRootDomain = rootDomainForHost(fullSubdomain);
        } catch (e) {}

        // Never BLOCK the top-level document (the scanned page OR a main-frame
        // redirect target). Aborting it makes the navigation never commit (page
        // stays at about:blank → navigation timeout), silently breaking any
        // scanned URL that matches our own filter lists (adblock / blocked /
        // blockDomainsByUrl) — common on adult/pirate/stream domains. This flag
        // ONLY guards the abort paths below; the request still flows through the
        // match logic, so a main-frame redirect destination (e.g. a
        // filecrypt → ad-domain hop) is still captured via filterRegex/dig/whois.
        // isNavigationRequest is true for sub-frame docs too, so the mainFrame()
        // check keeps ad iframes blockable.
        let isMainFrameDoc = false;
        try { isMainFrameDoc = request.isNavigationRequest() && request.frame() === page.mainFrame(); } catch (_) {}

        // Check against ALL first-party domains (original + all redirects)
        const isFirstParty = checkedRootDomain && firstPartyDomains.has(checkedRootDomain);

        // Enhanced debug logging to show which frame the request came from
        if (forceDebug) {
          let debugFrameUrl = 'unknown-frame';
          let isMainFrame = false;
          
          try {
            const frame = request.frame();
            if (frame) {
              debugFrameUrl = frame.url();
              isMainFrame = frame === page.mainFrame();
            }
          } catch (frameErr) {
            debugFrameUrl = 'detached-frame';
          }
          console.log(formatLogMessage('debug', `${messageColors.highlight('[req]')}[frame: ${isMainFrame ? 'main' : 'iframe'}] ${debugFrameUrl} → ${checkedUrl}`));
        }

        // Apply adblock-rs filter-list rules BEFORE expensive regex checks
        // for better performance. Gated on !disableAdblock so per-URL configs
        // (e.g. for popup/redirect chain capture) can bypass it.
        if (!disableAdblock && adblockEnabled && adblockMatcher) {
          try {
            const result = adblockMatcher.shouldBlock(
              checkedUrl,
              currentUrl,
              request.resourceType()
            );

            if (result.blocked && !isMainFrameDoc) {
              adblockStats.blocked++;
              if (forceDebug) {
                console.log(formatLogMessage('debug', `${messageColors.blocked('[adblock]')} ${checkedUrl} (${result.reason})`));
              }
              request.abort('blockedbyclient');
              return;
            }
            if (result.blocked && isMainFrameDoc && forceDebug) {
              // Matched a filter rule but it's the page we're scanning (or a
              // main-frame redirect target) — allow it (blocking the top-level
              // document aborts navigation). It still flows through the matcher.
              console.log(formatLogMessage('debug', `${messageColors.highlight('[adblock]')} top-level document ${checkedUrl} matched (${result.reason}) — allowed (never block the scanned page)`));
            }
            adblockStats.allowed++;
          } catch (err) { /* Silently continue on adblock errors */ }
        }

        // Show --debug output and the url while its scanning
        if (forceDebug) {
          const timestamp = new Date().toISOString();
          const logEntry = `${timestamp} [debug req][${simplifiedCurrentUrl}] ${checkedUrl}\n`;

          // Output to console
          console.log(formatLogMessage('debug', `${messageColors.highlight('[req]')}[${simplifiedCurrentUrl}] ${checkedUrl}`));

          // Output to file (buffered)
          bufferedLogWrite(debugLogFile, logEntry);
        }
        const reqUrl = checkedUrl;

        const reqDomain = perSiteSubDomains ? fullSubdomain : checkedRootDomain;

        // ignoreDomainsByUrl — if any pattern matches this URL, mark the root domain as ignored for the rest of the scan
        if (_ignoreDomainsByUrlRegexes.length > 0 && checkedRootDomain && !_dynamicallyIgnoredDomains.has(checkedRootDomain)) {
          for (let i = 0; i < _ignoreDomainsByUrlRegexes.length; i++) {
            if (_ignoreDomainsByUrlRegexes[i].test(reqUrl)) {
              _dynamicallyIgnoredDomains.add(checkedRootDomain);
              if (forceDebug) {
                console.log(formatLogMessage('debug', `${IGNORE_DOMAINS_BY_URL_TAG} ${checkedRootDomain} ignored — matched pattern: ${_ignoreDomainsByUrlRegexes[i].source}`));
              }
              break;
            }
          }
        }

        // blockDomainsByUrl trigger — symmetric to ignoreDomainsByUrl above.
        // If any pattern matches this URL, mark the root domain as blocked
        // for the rest of the scan. The gate immediately below catches the
        // triggering request itself + any future request on this domain or
        // its subdomains (parent-walk via matchesDynamicBlock).
        if (_blockDomainsByUrlRegexes.length > 0 && checkedRootDomain && !_dynamicallyBlockedDomains.has(checkedRootDomain)) {
          for (let i = 0; i < _blockDomainsByUrlRegexes.length; i++) {
            if (_blockDomainsByUrlRegexes[i].test(reqUrl)) {
              _dynamicallyBlockedDomains.add(checkedRootDomain);
              if (forceDebug) {
                console.log(formatLogMessage('debug', `${BLOCK_DOMAINS_BY_URL_TAG} ${checkedRootDomain} blocked — matched pattern: ${_blockDomainsByUrlRegexes[i].source}`));
              }
              break;
            }
          }
        }
        // blockDomainsByUrl gate — abort if reqDomain (or a parent) is in
        // the dynamic block Set. Fires BEFORE the static blocked-regex
        // check so domain-based blocks short-circuit without paying the
        // per-URL regex scan. Same abort reason as the static path so
        // request.failure() observers see consistent metadata.
        if (reqDomain && _dynamicallyBlockedDomains.size > 0 && matchesDynamicBlock(reqDomain) && !isMainFrameDoc) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `${BLOCK_DOMAINS_BY_URL_TAG} aborting ${reqUrl} (domain ${reqDomain} dynamically blocked)`));
          }
          request.abort('blockedbyclient');
          return;
        }

        let blockedMatchIndex = -1;
        for (let i = 0; i < allBlockedRegexes.length; i++) {
          if (allBlockedRegexes[i].test(reqUrl)) {
            blockedMatchIndex = i;
            break;
          }
        }
        if (blockedMatchIndex !== -1 && !isMainFrameDoc) {
          // Always track the hit (zero-cost on the un-debug path) so the
          // scan-end summary can show which patterns are doing work vs.
          // which are stale and ready to prune. Keyed by pattern.source --
          // identical patterns from site + global lists roll up together,
          // which matches how users think about them.
          const matchedPatternSrc = allBlockedRegexes[blockedMatchIndex].source;
          _blockedPatternHits.set(matchedPatternSrc, (_blockedPatternHits.get(matchedPatternSrc) || 0) + 1);

          if (forceDebug) {
            const matchedPattern = matchedPatternSrc;
            const patternSource = blockedMatchIndex < blockedRegexes.length ? 'site' : 'global';
            console.log(formatLogMessage('debug', `${messageColors.blocked('[blocked]')}[${simplifiedCurrentUrl}] ${reqUrl} blocked by ${patternSource} pattern: ${matchedPattern}`));
            
            // Also log to file (buffered)
            const timestamp = new Date().toISOString();
            bufferedLogWrite(debugLogFile, `${timestamp} [blocked][${simplifiedCurrentUrl}] ${reqUrl} (${patternSource} pattern: ${matchedPattern})\n`);
          }
          
          // NEW: Check if even_blocked is enabled and this URL matches filter regex
          if (evenBlocked) {
            // reqDomain already defined above
            if (reqDomain && !matchesIgnoreDomain(reqDomain, ignoreDomains)) {
              for (const re of regexes) {
                if (re.test(reqUrl)) {
                  const evenBlockedRegexPattern = re.source;
                  const resourceType = request.resourceType();

                  // Apply same filtering logic as unblocked requests. The
                  // `size === 0` arm is what makes that comment true: the main
                  // matcher gates on `allowedResourceTypesSet.size > 0`, so an
                  // empty set there means "no filtering", while this path had no
                  // size check and so treated an empty set as "match nothing" --
                  // the two disagreed for `resourceTypes: []` plus
                  // `even_blocked: true`.
                  if (!allowedResourceTypesSet || allowedResourceTypesSet.size === 0 ||
                      allowedResourceTypesSet.has(resourceType)) {
                    if (dryRunMode) {
                      addDryRunMatch(matchedDomains, {
                        regex: evenBlockedRegexPattern,
                        domain: reqDomain,
                        resourceType: resourceType,
                        fullUrl: reqUrl,
                        isFirstParty: isFirstParty,
                        wasBlocked: true
                      });
                    } else {
                      addMatchedDomain(reqDomain, resourceType, fullSubdomain, reqUrl);
                    }
                    matchedRegexPatterns.add(evenBlockedRegexPattern);

                    if (siteConfig.verbose === 1) {
                      const resourceInfo = (adblockRulesMode || siteConfig.adblock_rules) ? ` (${resourceType})` : '';
                      console.log(formatLogMessage('match', `[${simplifiedCurrentUrl}] ${reqUrl} matched regex: ${evenBlockedRegexPattern} and resourceType: ${resourceType}${resourceInfo}`));
                    }
                    if (dumpUrls) {
                      const timestamp = new Date().toISOString();
                      const resourceInfo = (adblockRulesMode || siteConfig.adblock_rules) ? ` (${resourceType})` : '';
                      bufferedLogWrite(matchedUrlsLogFile, `${timestamp} [match][${simplifiedCurrentUrl}] ${reqUrl} (resourceType: ${resourceType})${resourceInfo} [BLOCKED BUT ADDED]\n`);
                    }
                    break; // Only match once per URL
                  }
                }
              }
            }
          }
          
          request.abort('blockedbyclient');
          return;
        }

      
        if (!reqDomain) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Skipping request with unparseable URL: ${reqUrl}`));
          }
          request.continue();
          return;
        }

      // Skip matching if this full subdomain is one of the redirect intermediaries
      if (redirectDomainsToExclude && redirectDomainsToExclude.includes(fullSubdomain)) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Skipping redirect intermediary domain: ${reqDomain}`));
          }
          request.continue();
          return;
        }

        // Early ignoreDomains gate — skip regex + dig/whois entirely for domains
        // in the ignoreDomains list (or dynamically-ignored ones populated by
        // ignoreDomainsByUrl above). Mirrors the popup handler's early gate so
        // the main path doesn't waste a dig/whois lookup on domains that
        // post-processing/output filters will strip anyway.
        if (matchesIgnoreDomain(reqDomain, ignoreDomains)) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Skipping ignoreDomains match: ${reqDomain}`));
          }
          request.continue();
          return;
        }

        // === ENHANCED REGEX MATCHING WITH AND/OR LOGIC ===
        let regexMatched = false;
        let matchedRegexPattern = null;

        if (regexes.length > 0) {
          if (useRegexAnd) {
            // AND logic: ALL regex patterns must match the same URL
            const allMatch = regexes.every(re => re.test(reqUrl));
            if (allMatch) {
              regexMatched = true;
              matchedRegexPattern = regexes.map(re => re.source).join(' AND ');
              if (forceDebug) {
                console.log(formatLogMessage('debug', `URL ${reqUrl} matched ALL regex patterns (AND logic)`));
              }
            }
          } else {
            // OR logic: ANY regex pattern can match (original behavior)
            for (const re of regexes) {
              if (re.test(reqUrl)) {
                regexMatched = true;
                matchedRegexPattern = re.source;
                break;
              }
            }
          }
        }

        if (regexMatched) {
            const resourceType = request.resourceType();
            
           // *** UNIVERSAL RESOURCE TYPE FILTER ***
           // Check resourceTypes filter FIRST, before ANY processing (nettools, searchstring, immediate matching)
           if (allowedResourceTypesSet && allowedResourceTypesSet.size > 0) {
             if (!allowedResourceTypesSet.has(resourceType)) {
               if (forceDebug) {
                 console.log(formatLogMessage('debug', `URL ${reqUrl} matches regex but resourceType '${resourceType}' not in allowed types [${Array.from(allowedResourceTypesSet).join(', ')}]. Skipping ALL processing.`));
               }
               // Skip this URL entirely - doesn't match required resource types
               request.continue();
               return;
             }
           }
           
           // Check party filtering AFTER regex match but BEFORE domain processing
           if (isFirstParty && (siteConfig.firstParty === false || siteConfig.firstParty === 0)) {
             if (forceDebug) {
               console.log(formatLogMessage('debug', `Skipping first-party match: ${reqUrl} (firstParty disabled)`));
             }
             // Skip this URL - it's first-party but firstParty is disabled
             request.continue();
             return;
           }
           if (!isFirstParty && (siteConfig.thirdParty === false || siteConfig.thirdParty === 0)) {
             if (forceDebug) {
               console.log(formatLogMessage('debug', `Skipping third-party match: ${reqUrl} (thirdParty disabled)`));
             }
             // Skip this URL - it's third-party but thirdParty is disabled
             request.continue();
             return;
           }
 
            // REMOVED: Check if this URL matches any blocked patterns - if so, skip detection but still continue browser blocking
            // This check is no longer needed here since even_blocked handles it above
            
          // Check if nettools validation is required - if so, NEVER add domains immediately
          if (hasNetTools) {
            // Call nettools handler BEFORE exiting
            if (hasNetTools && !hasSearchString && !hasSearchStringAnd) {
              // Create and execute nettools handler
              const netToolsHandler = createNetToolsHandler({
                logWrite: bufferedLogWrite,   // share nwss's 2s log batch so these lines stay in write order
                whoisTerms,
                whoisOrTerms,
               processedWhoisDomains: globalProcessedWhoisDomains,
               processedDigDomains: globalProcessedDigDomains,
                whoisDelay: siteConfig.whois_delay !== undefined ? siteConfig.whois_delay : whois_delay,
                whoisServer,
                whoisServerMode: siteConfig.whois_server_mode || whois_server_mode,
                debugLogFile,
                digTerms,
                digOrTerms,
                digRecordType,
                digSubdomain: siteConfig.dig_subdomain === true,
                dryRunCallback: dryRunMode ? createEnhancedDryRunCallback(matchedDomains, forceDebug) : null,
                matchedDomains,
                addMatchedDomain,
                isDomainAlreadyDetected: isLocallyDetected,
                onWhoisResult: smartCache ? (domain, result) => smartCache.cacheNetTools(domain, 'whois', result) : undefined,
                onDigResult: smartCache ? (domain, result, recordType) => smartCache.cacheNetTools(domain, 'dig', result, recordType) : undefined,
                cachedWhois: smartCache ? smartCache.getCachedNetTools(reqDomain, 'whois') : null,
                cachedDig: smartCache ? smartCache.getCachedNetTools(reqDomain, 'dig', digRecordType) : null,
                currentUrl,
                getRootDomain,
                siteConfig,
                dumpUrls,
                matchedUrlsLogFile,
                forceDebug,
                fs,
                ignoreDomains,
                matchesIgnoreDomain
              });

              // Execute nettools check asynchronously
              const originalDomain = fullSubdomain;
              trackNetToolsHandler(() => netToolsHandler(reqDomain, originalDomain));
            }
            if (forceDebug) {
              console.log(formatLogMessage('debug', `${reqUrl} has nettools validation required - skipping immediate add`));
            }
            request.continue();
            return;
          }
           
           // If NO searchstring AND NO nettools are defined, match immediately (existing behavior)
           if (!hasSearchString && !hasSearchStringAnd && !hasNetTools) {
             if (dryRunMode) {
               addDryRunMatch(matchedDomains, {
                 regex: matchedRegexPattern,
                 domain: reqDomain,
                 resourceType: resourceType,
                 fullUrl: reqUrl,
                 isFirstParty: isFirstParty
               });
             } else {
               // Pass null for fullSubdomain (not the in-scope hostname) to keep
               // this path's dedup key as the root domain exactly as before —
               // only matchedUrl is new here, for output_regex.
               addMatchedDomain(reqDomain, resourceType, null, reqUrl);
             }
             if (matchedRegexPattern) matchedRegexPatterns.add(matchedRegexPattern);
             if (siteConfig.verbose === 1) {
               const resourceInfo = (adblockRulesMode || siteConfig.adblock_rules) ? ` (${resourceType})` : '';
              console.log(formatLogMessage('match', `[${simplifiedCurrentUrl}] ${reqUrl} matched regex: ${matchedRegexPattern} and resourceType: ${resourceType}${resourceInfo}`));
             }
             if (dumpUrls) {
               const timestamp = new Date().toISOString();
               const resourceInfo = (adblockRulesMode || siteConfig.adblock_rules) ? ` (${resourceType})` : '';
               bufferedLogWrite(matchedUrlsLogFile, `${timestamp} [match][${simplifiedCurrentUrl}] ${reqUrl} (resourceType: ${resourceType})${resourceInfo}\n`);
             }
            } else if (hasNetTools && !hasSearchString && !hasSearchStringAnd) {
             // If nettools are configured (whois/dig), perform checks on the domain
             // Skip nettools check if full subdomain was already detected in THIS scan
             if (localDetectedDomains.has(fullSubdomain)) {
               if (forceDebug) {
                 console.log(formatLogMessage('debug', `Skipping nettools check for already detected subdomain: ${fullSubdomain}`));
               }
               // Skip to next URL
               request.continue();
               return;
             }
             
             if (forceDebug) {
               console.log(formatLogMessage('debug', `${reqUrl} matched regex ${matchedRegexPattern} and resourceType ${resourceType}, queued for nettools check`));
             }

             // IMPORTANT: Do NOT add domain immediately when nettools validation is required
             // The nettools handler will add the domain only if validation passes
             if (forceDebug) {
               console.log(formatLogMessage('debug', `Domain ${reqDomain} queued for mandatory nettools validation (dig: ${JSON.stringify(siteConfig.dig)})`));
             }

             if (dryRunMode) {
               addDryRunMatch(matchedDomains, {
                 regex: matchedRegexPattern,
                 domain: reqDomain,
                 resourceType: resourceType,
                 fullUrl: reqUrl,
                 isFirstParty: isFirstParty,
                 needsNetToolsCheck: true
               });
             }
             
             // Create and execute nettools handler
             // Check smart cache for nettools results (if cache is enabled)
             const cachedWhois = smartCache ? smartCache.getCachedNetTools(reqDomain, 'whois') : null;
             const cachedDig = smartCache ? smartCache.getCachedNetTools(reqDomain, 'dig', digRecordType) : null;
             
             if ((cachedWhois || cachedDig) && forceDebug) {
               console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Using cached nettools results for ${reqDomain}`));
             }
             
             // Create nettools handler with cache callbacks (if cache is enabled)
             const netToolsHandler = createNetToolsHandler({
               logWrite: bufferedLogWrite,   // share nwss's 2s log batch so these lines stay in write order
               whoisTerms,
               whoisOrTerms,
               processedWhoisDomains: globalProcessedWhoisDomains,
               processedDigDomains: globalProcessedDigDomains,
               whoisDelay: siteConfig.whois_delay !== undefined ? siteConfig.whois_delay : whois_delay, // Site-specific or global fallback
	       whoisServer, // Pass whois server configuration
               whoisServerMode: siteConfig.whois_server_mode || whois_server_mode,
               debugLogFile,
               digTerms,
               digOrTerms,
               digRecordType,
               digSubdomain: siteConfig.dig_subdomain === true,
               // Add dry run callback for nettools results
               dryRunCallback: dryRunMode ? createEnhancedDryRunCallback(matchedDomains, forceDebug) : null,
               matchedDomains,
               addMatchedDomain,
               isDomainAlreadyDetected: isLocallyDetected,
               // Add cache callbacks if smart cache is available and caching is enabled
               onWhoisResult: smartCache ? (domain, result) => {
                 smartCache.cacheNetTools(domain, 'whois', result);
               } : undefined,
               onDigResult: smartCache ? (domain, result, recordType) => {
                 smartCache.cacheNetTools(domain, 'dig', result, recordType);
               } : undefined,
               cachedWhois,
               cachedDig,
               currentUrl,
               getRootDomain,
               siteConfig,
               dumpUrls,
               matchedUrlsLogFile,
               forceDebug,
               fs,
               ignoreDomains,
               matchesIgnoreDomain
             });

             // Execute nettools check asynchronously
            const originalDomain = fullSubdomain; // Use full subdomain for nettools
            trackNetToolsHandler(() => netToolsHandler(reqDomain, originalDomain));

             // Do NOT continue processing this request for immediate domain addition
             // The nettools handler is responsible for adding the domain if validation passes
             if (forceDebug) {
               console.log(formatLogMessage('debug', `Request processing halted for ${reqUrl} - awaiting nettools validation`));
             }
           } else {
             // If searchstring or searchstring_and IS defined (with or without nettools), queue for content checking
             // Skip searchstring check if full subdomain was already detected in THIS scan
             if (localDetectedDomains.has(fullSubdomain)) {
               if (forceDebug) {
                 console.log(formatLogMessage('debug', `Skipping searchstring check for already detected subdomain: ${fullSubdomain}`));
               }
               // Skip to next URL
               request.continue();
               return;
             }
             if (forceDebug) {
               const searchType = hasSearchStringAnd ? 'searchstring_and' : 'searchstring';
               console.log(formatLogMessage('debug', `${reqUrl} matched regex ${matchedRegexPattern} and resourceType ${resourceType}, queued for ${searchType} content search`));
             }
             if (dryRunMode) {
               addDryRunMatch(matchedDomains, {
                 regex: matchedRegexPattern,
                 domain: reqDomain,
                 resourceType: resourceType,
                 fullUrl: reqUrl,
                 isFirstParty: isFirstParty,
                 needsSearchStringCheck: true
               });
             }
             // If we have BOTH searchstring AND nettools, ensure nettools validation still happens
             if (hasNetTools) {
               if (forceDebug) {
                 console.log(formatLogMessage('debug', `${reqUrl} requires both content and nettools validation`));
               }
             }
           }
           
           // If curl is enabled, download and analyze content immediately
           if (useCurl) {
             // Check bypass_cache before attempting cache lookup (curl mode)
             let cachedContent = null;
             if (!shouldBypassCacheForUrl(reqUrl, siteConfig)) {
               // Check request cache first if smart cache is available and caching is enabled
               cachedContent = smartCache ? smartCache.getCachedRequest(reqUrl, {
                 method: 'GET',
                 headers: { 'user-agent': curlUserAgent },
                 siteConfig: siteConfig
               }) : null;
             }
             
             if (cachedContent && forceDebug) {
               console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Using cached response content for ${reqUrl.substring(0, 50)}...`));
               // Process cached content instead of fetching
             } else {
             try {
               // Use grep handler if both grep and searchstring/searchstring_and are enabled
               if (useGrep && (hasSearchString || hasSearchStringAnd)) {
                 const grepHandler = createGrepHandler({
                   regexes,
                   searchStrings,
                   searchStringsAnd,
                   matchedDomains,
                   addMatchedDomain, // Pass the helper function
                   isDomainAlreadyDetected: isLocallyDetected,
                   onContentFetched: smartCache && !ignoreCache ? (url, content) => {
                     // Only cache if not bypassing cache
                     if (!shouldBypassCacheForUrl(url, siteConfig)) {
                       smartCache.cacheRequest(url, { method: 'GET', siteConfig }, { body: content, status: 200 });
                     }
                   } : undefined,
                   currentUrl,
                   perSiteSubDomains,
                   ignoreDomains,
                   matchesIgnoreDomain,
                   getRootDomain,
                   siteConfig,
                   dumpUrls,
                   matchedUrlsLogFile,
                   logWrite: bufferedLogWrite,   // share nwss's 2s log batch so these lines stay in write order
                   forceDebug,
                   userAgent: curlUserAgent,
                   resourceType,
                   // Pass both flags separately — createGrepHandler now
                   // applies AND logic when hasSearchStringAnd is set.
                   // Previously OR'd into hasSearchString and the AND
                   // patterns were silently dropped.
                   hasSearchString,
                   hasSearchStringAnd,
                   grepOptions: {
                     ignoreCase: true,
                     wholeWord: false,
                     regex: false
                   }
                 });
                 
                 setImmediate(() => grepHandler(reqUrl));
               } else {
                 // Use regular curl handler
                 const curlHandlerFromCurlModule = createCurlModuleHandler({
                   searchStrings,
                   searchStringsAnd,
                   hasSearchStringAnd,
                   regexes,
                   matchedDomains,
                   addMatchedDomain,
                   isDomainAlreadyDetected: isLocallyDetected,
                   onContentFetched: smartCache && !ignoreCache ? (url, content) => {
                     // Only cache if not bypassing cache
                     if (!shouldBypassCacheForUrl(url, siteConfig)) {
                       smartCache.cacheRequest(url, { method: 'GET', siteConfig }, { body: content, status: 200 });
                     }
                   } : undefined,
                   currentUrl,
                   perSiteSubDomains,
                   ignoreDomains,
                   matchesIgnoreDomain,
                   getRootDomain,
                   siteConfig,
                   dumpUrls,
                   matchedUrlsLogFile,
                   logWrite: bufferedLogWrite,   // share nwss's 2s log batch so these lines stay in write order
                   forceDebug,
                   userAgent: curlUserAgent,
                   resourceType,
                   hasSearchString: hasSearchString || hasSearchStringAnd
                 });
                 
                 setImmediate(() => curlHandlerFromCurlModule(reqUrl));
               }
             } catch (curlErr) {
               if (forceDebug) {
                 console.log(formatLogMessage('debug', `Curl handler failed for ${reqUrl}: ${curlErr.message}`));
               }
             }
             }
            } else if (useGrep && (hasSearchString || hasSearchStringAnd)) {
             // Use grep with response handler (no curl)
             if (forceDebug) {
               console.log(formatLogMessage('debug', `${GREP_RESPONSE_TAG} Queuing ${reqUrl} for grep analysis via response handler`));
             }
             
             // Queue for grep processing via response handler
             // The response handler will download content and call grep
             if (dryRunMode) {
               matchedDomains.get('dryRunMatches').push({
                 regex: matchedRegexPattern,
                 domain: reqDomain,
                 resourceType: resourceType,
                 fullUrl: reqUrl,
                 isFirstParty: isFirstParty,
                 needsGrepCheck: true
               });
             }
             
             // Don't process immediately - let response handler do the work
             if (forceDebug) {
               console.log(formatLogMessage('debug', `URL ${reqUrl} queued for grep analysis via response handler`));
             }
           }
          // No break needed since we've already determined if regex matched
        }
        request.continue();
      });

      // Mark page as actively processing network requests
      updatePageUsage(page, true);

     // Add response handler if searchstring is defined and either no curl, or grep without curl
     if ((hasSearchString || hasSearchStringAnd) && (!useCurl || (useGrep && !useCurl))) {
       const responseHandler = createResponseHandler({
         searchStrings,
         searchStringsAnd,
         hasSearchStringAnd,
         regexes,
         matchedDomains,
         addMatchedDomain, // Pass the helper function
         bypassCache: (url) => shouldBypassCacheForUrl(url, siteConfig),
         isDomainAlreadyDetected: isLocallyDetected,
         onContentFetched: smartCache && !ignoreCache ? (url, content) => {
           // Only cache if not bypassing cache
           if (!shouldBypassCacheForUrl(url, siteConfig)) {
             smartCache.cacheRequest(url, { method: 'GET', siteConfig }, { body: content, status: 200 });
           }
         } : undefined,
         currentUrl,
         perSiteSubDomains,
         useGrep, // Pass grep flag to response handler
         ignoreDomains,
         matchesIgnoreDomain,
         getRootDomain,
         siteConfig,
         dumpUrls,
         matchedUrlsLogFile,
         logWrite: bufferedLogWrite,   // share nwss's 2s log batch so these lines stay in write order
         forceDebug,
         resourceType: null // Response handler doesn't have direct access to resource type
       });

       page.on('response', responseHandler);
     }

      const interactEnabled = siteConfig.interact === true;
      
      // Create optimized interaction configuration for this site
      const interactionConfig = createInteractionConfig(currentUrl, siteConfig);
      
      // Mark page as actively processing interactions
      updatePageUsage(page, true);
      
      // Runtime CSS blocking fallback, for the case where the pre-navigation
      // injection did not take. Id-guarded inside, so this is a no-op when it did.
      await applyCssBlockingNow(page, cssBlockedSelectors, { currentUrl });

      try {
        // Use custom goto options if provided, otherwise default to 'load'
        // load                  Wait for all resources (default)
        // domcontentloaded      Wait for DOM only
        // networkidle0          Wait until 0 network requests for 500ms
        // networkidle2          Wait until ≤2 network requests for 500ms
        
        // Note: For Puppeteer 22.x compatibility, avoid deprecated timeout patterns
        // Use explicit Promise-based timeouts instead of page.waitForTimeout()

        // Use faster defaults for sites with long timeouts to improve responsiveness
        const isFastSite = timeout <= TIMEOUTS.FAST_SITE_THRESHOLD;
        const defaultWaitUntil = 'domcontentloaded'; // Always use faster option in Puppeteer 23.x
 
        // Enhanced navigation options for Puppeteer 23.x
        const defaultGotoOptions = {
          waitUntil: defaultWaitUntil,
          timeout, // the site's own timeout, unclamped -- see the note below
          // Puppeteer 23.x: Fixed referrer header handling
          ...(siteConfig.referrer_headers && (() => {
            const referrerUrl = getReferrerForUrl(currentUrl, siteConfig.referrer_headers, siteConfig.referrer_disable, forceDebug);
            return referrerUrl 
              ? { referer: referrerUrl } 
              : {};
          })())
        };
        const gotoOptions = siteConfig.goto_options 
          ? { ...defaultGotoOptions, ...siteConfig.goto_options } : defaultGotoOptions;

        // The goto timeout used to be Math.min(timeout, TIMEOUTS.DEFAULT_PAGE).
        // That ceiling entered as Math.min(timeout, 30000) "for faster
        // failures" and was only renamed by the magic-numbers refactor, so a
        // config asking for `timeout: 120000` navigated with 35000 and reported
        // "Navigation timeout of 35000 ms exceeded" -- a number present in no
        // config. 0e28987 logged the clamp instead of moving it, to measure how
        // often it bit; it bites always (every site in every config in this tree
        // asks for more than 35000) and a live run lost 2 of 13 URLs to it in a
        // single round. The per-URL budget was already sized for the UNCLAMPED
        // value -- PER_URL_TIMEOUT_MS adds its 30s margin to task.config.timeout,
        // not to the capped one -- so this ceiling was the one place a site's
        // configured number silently did not apply.
        //
        // What is left below is an OVERRIDE, not a clamp: only an explicit
        // goto_options.timeout can now shorten a navigation.
        if (forceDebug && gotoOptions.timeout < timeout) {
          console.log(formatLogMessage('debug', `navigation timeout ${timeout}ms overridden to ${gotoOptions.timeout}ms by goto_options.timeout for ${currentUrl}`));
        }

        // Enhanced navigation with redirect handling - passes existing gotoOptions
        let navigationResult;
        try {
          navigationResult = await navigateWithRedirectHandling(page, currentUrl, siteConfig, gotoOptions, forceDebug, formatLogMessage);
        } catch (navErr) {
          // Only handle genuine timeouts here, not chrome-error:// redirects.
          // pageUrl === 'about:blank' means the navigation never committed
          // (server never responded) — treat as a real failure, not a partial
          // page; only a page that actually reached a URL is worth observing.
          let pageUrl = '';
          try { if (!page.isClosed()) pageUrl = page.url(); } catch {}
          const isPopupFailure = navErr.message.includes('chrome-error://') || navErr.message.includes('invalid URL') ||
            pageUrl.startsWith('chrome-error://') || pageUrl === 'about:blank';
          if ((navErr.message.includes('timeout') || navErr.message.includes('Timeout')) && !isPopupFailure) {
            // The OLD fallback retried with networkidle2 — STRICTER than the
            // domcontentloaded default, so it could never rescue a
            // domcontentloaded timeout (and Puppeteer 25 has no 'commit', i.e.
            // nothing more lenient). Two-tier recovery instead:
            //   1. If the site used a wait STRICTER than domcontentloaded, do one
            //      lenient retry with domcontentloaded (it fires earlier).
            //   2. Otherwise proceed with the partially-loaded page rather than
            //      discarding the URL — it exists and requests already fired
            //      (captured by page.on('request')); the delay/interact phase
            //      below keeps capturing. Streaming/embed/media pages routinely
            //      never reach DOM-ready (a connection stays open) but their
            //      ad/tracker calls fired early.
            const primaryWait = gotoOptions.waitUntil || defaultWaitUntil;
            let recovered = false;
            if (primaryWait !== 'domcontentloaded') {
              try {
                if (forceDebug) console.log(formatLogMessage('debug', `Navigation timeout (${primaryWait}), retrying with waitUntil:domcontentloaded for ${currentUrl}`));
                const fallbackOptions = { ...gotoOptions, waitUntil: 'domcontentloaded', timeout: Math.min(timeout, 15000) };
                navigationResult = await navigateWithRedirectHandling(page, currentUrl, siteConfig, fallbackOptions, forceDebug, formatLogMessage);
                recovered = true;
              } catch (_) { /* fall through to proceed-with-partial */ }
            }
            if (!recovered) {
              let partialUrl = currentUrl;
              try { if (!page.isClosed()) partialUrl = page.url() || currentUrl; } catch {}
              if (forceDebug) console.log(formatLogMessage('debug', `Navigation timeout — proceeding with partially-loaded page for ${currentUrl}`));
              navigationResult = { finalUrl: partialUrl, redirected: false, redirectChain: [currentUrl], originalUrl: currentUrl, redirectDomains: [], httpStatus: null, cfRay: null };
            }
          } else if (navErr.message.includes('ERR_TOO_MANY_REDIRECTS')) {
            // Redirect-cloaking chain exceeded Chrome's ~20-hop per-navigation
            // ceiling, so goto() rejected. Two recovery paths — they cover
            // opposite cases run-to-run, so try both:
            //   1. Browser ride-through (free): a JS/meta hop on a committed
            //      intermediate page resets Chrome's counter and carries the page
            //      to the end site on its own. Check if it already happened, else
            //      wait briefly for it.
            //   2. curl-resolve (fallback, only if the page parked on
            //      chrome-error): curl follows the chain (it gets the real chain,
            //      not headless Chrome's endless loop) to the JS-handoff page;
            //      navigating there directly is a SHORT hop that reaches the end
            //      site. Skipped under proxy/VPN — curl runs DIRECT from the host
            //      and would leak the real IP / resolve from the wrong network.
            // If neither reaches a real page, keep the chain requests already
            // captured (grouped under the original URL, never chrome-error).
            let landedUrl = '';
            const isRealPage = (u) => !!u && /^https?:\/\//.test(u) && !u.startsWith('chrome-error://') && u !== currentUrl;

            // 1) Browser ride-through — may have completed during goto(); if not,
            //    wait for the next navigation(s) to carry it through.
            try { if (!page.isClosed() && isRealPage(page.url())) landedUrl = page.url(); } catch {}
            for (let r = 0; r < 3 && !landedUrl; r++) {
              try {
                await page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 8000 });
                if (!page.isClosed() && isRealPage(page.url())) landedUrl = page.url();
              } catch { break; } // no further navigation — stop waiting
            }
            if (landedUrl && forceDebug) console.log(formatLogMessage('debug', `Too many redirects — browser rode through to ${landedUrl} for ${currentUrl}`));

            // 2) curl-resolve fallback — only if still parked (no ride-through).
            //    Opt-in via the site's `curl` option: if you didn't enable curl
            //    in the config, the scanner won't shell out to it here either
            //    (consistent with the content-analysis `curl` gate).
            if (!landedUrl) {
              const curlResolveOk = siteConfig.curl === true && !needsProxy(siteConfig) && !anyVpnConfigured && validateCurlAvailability().isAvailable;
              if (curlResolveOk) {
                let resolvedUrl = '';
                try {
                  // Fall back to the 'chrome' entry rather than a literal UA: a
                  // hardcoded copy here silently drifted a major behind the
                  // collection on the last bump, so curl advertised a different
                  // Chrome than the browser did.
                  const curlUa = USER_AGENT_COLLECTIONS.get((siteConfig.userAgent || 'chrome').toLowerCase())
                    || USER_AGENT_COLLECTIONS.get('chrome');
                  const cr = await runProcess('curl', ['-sL', '--max-redirs', '50', '--max-time', '20', '-o', '/dev/null', '-A', curlUa, '-w', '%{url_effective}', currentUrl], { timeout: 22000, maxStdout: 4096 });
                  const u = (cr.stdout || '').trim();
                  if (cr.code === 0 && /^https?:\/\//.test(u) && u !== currentUrl) resolvedUrl = u;
                } catch (_) { /* curl failed */ }
                if (resolvedUrl) {
                  if (forceDebug) console.log(formatLogMessage('debug', `Too many redirects — curl resolved the chain to ${resolvedUrl}; navigating there directly for ${currentUrl}`));
                  // Navigate to the resolved endpoint; the streaming/embed end page
                  // often never reaches DOM-ready, so the goto may throw — either
                  // way it navigated, so adopt page.url().
                  try { navigationResult = await navigateWithRedirectHandling(page, resolvedUrl, siteConfig, gotoOptions, forceDebug, formatLogMessage); } catch (_) { /* timed out — use page.url() below */ }
                  try { if (!page.isClosed() && page.url() && !page.url().startsWith('chrome-error://')) landedUrl = page.url(); } catch {}
                } else if (forceDebug) {
                  console.log(formatLogMessage('debug', `Too many redirects — no ride-through and curl could not resolve; keeping chain captures for ${currentUrl}`));
                }
              } else if (forceDebug) {
                const why = siteConfig.curl !== true ? 'curl not enabled (curl:false)'
                  : (needsProxy(siteConfig) || anyVpnConfigured) ? 'proxy/VPN active'
                  : 'curl unavailable';
                console.log(formatLogMessage('debug', `Too many redirects — no ride-through and curl-resolve skipped (${why}); keeping chain captures for ${currentUrl}`));
              }
            }

            // navigateWithRedirectHandling may already have set navigationResult
            // (clean curl path). Otherwise build a partial from where we landed —
            // the end site if we rode through / curl'd, else the original URL with
            // the chain requests already captured.
            if (!navigationResult) {
              const fu = landedUrl || currentUrl;
              navigationResult = { finalUrl: fu, redirected: fu !== currentUrl, redirectChain: [currentUrl, fu], originalUrl: currentUrl, redirectDomains: [], httpStatus: null, cfRay: null };
            }
          } else {
            throw navErr;
          }
        }
        
        const { finalUrl, redirected, redirectChain, originalUrl, redirectDomains, httpStatus, cfRay } = navigationResult;
        
        // Check for same-page reload loops BEFORE redirect processing
        const loadCount = pageLoadHistory.get(currentUrl) || 0;
        pageLoadHistory.set(currentUrl, loadCount + 1);
        
        if (loadCount >= MAX_SAME_PAGE_LOADS) {
          const samePageError = `Same page loaded ${loadCount + 1} times: ${currentUrl}`;
          console.warn(`⚠ ${samePageError} - possible infinite reload loop`);
          throw new Error(`Same-page loop detected: ${samePageError}`);
        }
        
        currentPageUrl = finalUrl || currentUrl;
        
        // Handle redirect to new domain
        if (redirected) {
          const originalDomain = safeGetDomain(originalUrl);
          const finalDomain = safeGetDomain(finalUrl);

          // Increment redirect counter
          redirectCount++;
          
          // Check for redirect loops
          if (redirectHistory.has(finalUrl)) {
            const loopError = `Redirect loop detected: ${finalUrl} already visited in chain`;
            console.warn(`⚠ ${loopError} for ${currentUrl}`);
            throw new Error(loopError);
          }
          
          // Check redirect depth
          if (redirectCount > MAX_REDIRECT_DEPTH) {
            const depthError = `Maximum redirect depth (${MAX_REDIRECT_DEPTH}) exceeded`;
            console.warn(`⚠ ${depthError} for ${currentUrl}`);
            throw new Error(`${depthError}: ${redirectCount} redirects`);
          }
          
          // Add URLs to history
          redirectHistory.add(currentUrl);
          redirectHistory.add(finalUrl);

          // Add redirect destination (and intermediates) to first-party domains
          // so the landed site's own resources aren't captured as third-party.
          // Opt out with redirect_first_party:false — then redirect targets stay
          // THIRD-PARTY and become eligible for filterRegex/dig under
          // thirdParty:true (e.g. capturing an ad/cloak redirect's end domain).
          // The originally-scanned domain (added earlier) stays first-party.
          const redirectsAreFirstParty = siteConfig.redirect_first_party !== false;
          if (redirectsAreFirstParty) {
            if (finalDomain) {
              firstPartyDomains.add(finalDomain);
            }
            // Also add any intermediate redirect domains as first-party
            if (redirectDomains && redirectDomains.length > 0) {
              redirectDomains.forEach(domain => {
                const rootDomain = safeGetDomain(`http://${domain}`, false);
                if (rootDomain) firstPartyDomains.add(rootDomain);
              });
            }
          } else if (forceDebug) {
            console.log(formatLogMessage('debug', `redirect_first_party:false — keeping redirect target ${finalDomain} third-party for ${currentUrl}`));
          }
          
          if (originalDomain !== finalDomain) {
            const isPopupRedirect = !finalUrl || finalUrl === 'about:blank' || finalUrl.startsWith('chrome-error://');
            if (!silentMode && !isPopupRedirect) {
              console.log(`🔄 Redirect detected: ${originalDomain} → ${finalDomain}`);
            }
            
            if (forceDebug) {
              console.log(formatLogMessage('debug', `Full redirect chain: ${redirectChain.join(' → ')}`));
              console.log(formatLogMessage('debug', `All first-party domains: ${Array.from(firstPartyDomains).join(', ')}`));
            }
            
            // VALIDATION: Only update currentUrl if finalUrl is a valid HTTP/HTTPS URL
            if (shouldProcessUrl(finalUrl, forceDebug)) {
              // Update currentUrl for all subsequent processing to use the final redirected URL
              currentUrl = finalUrl;

              // IMPORTANT: Also update effectiveCurrentUrl for first-party detection
              effectiveCurrentUrl = finalUrl;
              finalUrlAfterRedirect = finalUrl;
              
              // Update the redirect domains to exclude from matching
              if (redirectDomains && redirectDomains.length > 0) {
                redirectDomainsToExclude = redirectDomains;
                
                if (forceDebug) {
                  console.log(formatLogMessage('debug', `Excluding redirect domains from matching: ${redirectDomains.join(', ')}`));
                }
              }
            } else {
              // Invalid final URL (ad popup redirect) - continue with original URL
              if (forceDebug) {
                console.log(formatLogMessage('debug', `Popup redirect ignored: ${originalDomain} → ${finalUrl}, keeping original: ${originalUrl}`));
              }
              // Continue with original URL — requests captured before the redirect are still valid
            }
          }
        }
        
        siteCounter++;

        // Enhanced Cloudflare handling with parallel detection
        // Only run parallel detection if cloudflare handling is explicitly configured
        const hasCloudflareConfig = siteConfig.cloudflare_bypass || siteConfig.cloudflare_phish;
        // forceDebug-gated: the result is only ever logged, never fed into the
        // bypass decision (handleCloudflareProtection runs its own detection),
        // so without --debug this was a page.evaluate per CF-configured URL
        // whose answer was thrown away.
        if (forceDebug && hasCloudflareConfig && siteConfig.cloudflare_parallel_detection !== false) {
          try {
            const parallelResult = await parallelChallengeDetection(page, forceDebug);
            if (parallelResult.hasAnyChallenge) {
              console.log(formatLogMessage('debug', `[cloudflare] Parallel detection found: ${parallelResult.challenges.join(', ')}`));
            }
          } catch (parallelErr) {
            if (forceDebug) {
              console.log(formatLogMessage('debug', `[cloudflare] Parallel detection failed: ${parallelErr.message}`));
            }
          }
        }

        // Handle all Cloudflare protections using the enhanced module. Pass
        // httpStatus and cfRay captured at goto time so the outcome log can
        // surface them — Puppeteer's response object is only available
        // immediately after page.goto, so handleCloudflareProtection can't
        // recover them from `page` alone.
        const cloudflareResult = await handleCloudflareProtection(page, currentUrl, siteConfig, forceDebug, { httpStatus, cfRay });

        if (cloudflareResult.cloudflareErrorPage) cloudflareScanStats.errorPages++;

        // Check if Cloudflare handling exceeded max retries and should terminate processing
        if (!cloudflareResult.overallSuccess && 
            (cloudflareResult.phishingWarning?.maxRetriesExceeded || 
             cloudflareResult.verificationChallenge?.maxRetriesExceeded ||
             cloudflareResult.phishingWarning?.loopDetected ||
             cloudflareResult.verificationChallenge?.loopDetected)) {
          throw new Error(`Cloudflare protection handling failed: ${cloudflareResult.errors.join('; ')}`);
        }

        // Check for retry recommendations
        if (cloudflareResult.errors && cloudflareResult.errors.length > 0) {
          const hasRetryableErrors = cloudflareResult.errors.some(err => 
            err.includes('timeout') || err.includes('network')
          );
          
          if (hasRetryableErrors && forceDebug) {
            console.log(formatLogMessage('debug', '[cloudflare] Errors may be retryable - consider enabling retry logic'));
          }
        }        

        // Log retry information if debug mode is enabled
        if (forceDebug && (cloudflareResult.phishingWarning?.attempts > 1 || cloudflareResult.verificationChallenge?.attempts > 1)) {
          console.log(formatLogMessage('debug', `[cloudflare] Total attempts - Phishing: ${cloudflareResult.phishingWarning?.attempts || 0}, Challenge: ${cloudflareResult.verificationChallenge?.attempts || 0}`));
        }

        if (!cloudflareResult.overallSuccess) {
          console.warn(`⚠ [cloudflare] Protection handling failed for ${currentUrl}:`);
          cloudflareResult.errors.forEach(error => {
            console.warn(`   - ${error}`);
          });
          // Continue with scan despite Cloudflare issues
        } else if (cloudflareResult.verificationChallenge?.attempted && cloudflareResult.verificationChallenge?.success && forceDebug) {
          // Require attempted === true so we don't log "Challenge solved using:
          // undefined" for pages that had no challenge to solve (success: true
          // is the natural state for that case).
          console.log(formatLogMessage('debug', `[cloudflare] Challenge solved using: ${cloudflareResult.verificationChallenge.method}`));
        }

        // Handle flowProxy protection if enabled
        if (flowproxyDetection) {
          const flowproxyResult = await handleFlowProxyProtection(page, currentUrl, siteConfig, forceDebug);

          if (flowproxyResult.flowProxyDetection.detected) {
            console.log(`🛡️  [flowproxy] FlowProxy protection detected on ${currentUrl}`);

            if (!flowproxyResult.overallSuccess) {
              console.warn(`⚠ [flowproxy] Protection handling failed for ${currentUrl}:`);
              flowproxyResult.errors.forEach(error => {
                console.warn(`   - ${error}`);
              });
            }

            if (flowproxyResult.warnings.length > 0) {
              flowproxyResult.warnings.forEach(warning => {
                console.warn(`⚠ [flowproxy] ${warning}`);
              });
            }
          }
        }

        console.log(formatLogMessage('info', `${messageColors.loaded('Loaded:')} (${siteCounter}/${totalUrls}) ${currentUrl}`));

        // FIX: Check page state before evaluation
        if (page && !page.isClosed()) {
          try {
            await page.evaluate(() => { console.log('Safe to evaluate on loaded page.'); });
          } catch (evalErr) {
            // Page closed during evaluation - safe to ignore
          }
        }
        
        // Mark page as processing frames
        updatePageUsage(page, true);
        
        // Wait for iframes to load and log them
        if (forceDebug) {
          try {
            // Use fast timeout helper for compatibility  
            await fastTimeout(TIMEOUTS.FRAME_LOAD_WAIT); // Give iframes time to load
            const frames = page.frames();
            console.log(formatLogMessage('debug', `Total frames found: ${frames.length}`));
            frames.forEach((frame, index) => {
          const frameUrl = frame.url();
          if (frameUrl &&
              frameUrl !== 'about:blank' &&
              frameUrl !== 'about:srcdoc' &&
              !frameUrl.startsWith('about:') &&
              !frameUrl.startsWith('data:') &&
              !frameUrl.startsWith('chrome-error://') &&
              !frameUrl.startsWith('chrome-extension://') &&
              frame !== page.mainFrame()) {
                console.log(formatLogMessage('debug', `Iframe ${index}: ${frameUrl}`));
              }
            });
          } catch (frameDebugErr) {
            console.log(formatLogMessage('debug', `Frame debugging failed: ${frameDebugErr.message}`));
          }
        }

      // Page finished initial loading - mark as idle
      updatePageUsage(page, false);
      } catch (err) {
        // Handle detached frame errors during navigation
        if (err.message.includes('Navigating frame was detached') || 
            err.message.includes('Attempted to use detached')) {
          // Silent handling - this is expected for iframe-heavy sites
          if (forceDebug) {
            console.log(formatLogMessage('debug', `Frame detachment during navigation (expected): ${currentUrl}`));
          }
          // Continue with partial success - don't fail completely
          currentPageUrl = currentUrl;
          siteCounter++;
          // Skip to post-navigation processing
        } else {
        // Enhanced error handling for redirect timeouts using redirect module
        const timeoutResult = await handleRedirectTimeout(page, currentUrl, err, safeGetDomain, forceDebug, formatLogMessage);
        
        if (timeoutResult.success) {
          const isPopupRedirect = timeoutResult.finalUrl && (timeoutResult.finalUrl === 'about:blank' || timeoutResult.finalUrl.startsWith('chrome-error://'));
          if (!isPopupRedirect) {
            console.log(`⚠ Partial redirect timeout recovered: ${safeGetDomain(currentUrl)} → ${safeGetDomain(timeoutResult.finalUrl)}`);
          }
          currentUrl = timeoutResult.finalUrl; // Use the partial redirect URL
          siteCounter++;
          // Continue processing with the redirected URL instead of throwing error
        } else {
          // Detect proxy-specific failures and provide clear diagnostics
          if (needsProxy(siteConfig) && err.message) {
            const proxyErrors = [
              'ERR_PROXY_CONNECTION_FAILED',
              'ERR_SOCKS_CONNECTION_FAILED',
              'ERR_TUNNEL_CONNECTION_FAILED',
              'ERR_PROXY_AUTH_UNSUPPORTED',
              'ERR_PROXY_AUTH_REQUESTED',
              'ERR_SOCKS_CONNECTION_HOST_UNREACHABLE',
              'ERR_PROXY_CERTIFICATE_INVALID',
              'ERR_NO_SUPPORTED_PROXIES'
            ];
            const proxyErr = proxyErrors.find(e => err.message.includes(e));
            if (proxyErr) {
              const info = getProxyInfo(siteConfig);
              console.error(formatLogMessage('error', `${PROXY_TAG} ${proxyErr} — proxy: ${info} — URL: ${currentUrl}`));
              console.error(formatLogMessage('error', `${PROXY_TAG} ${describeProxyFailureCause()}`));
            }
          }
          console.error(formatLogMessage('error', `Failed on ${currentUrl}: ${err.message}`));
          // Capture hard "dead domain" navigation errors for --show-dead-domains
          // (DNS doesn't resolve / host unreachable). Blocks, timeouts and CF
          // challenges are NOT dead — they're excluded by this match.
          // Only DEFINITIVE non-existence / unreachable signals — these now drive
          // the in-scan dead-domain SKIP (not just --show-dead-domains reporting),
          // so transient DNS errors must NOT match. The bare `ERR_DNS` used to
          // catch ERR_DNS_TIMED_OUT / ERR_DNS_MALFORMED_RESPONSE / ERR_DNS_SERVER_FAILED
          // (all transient) — dropped so a slow-DNS blip can't false-skip the
          // rest of a live host's URLs.
          const deadNav = /ERR_NAME_NOT_RESOLVED|ERR_ADDRESS_UNREACHABLE/.exec(err.message || '');
          if (deadNav) {
            recordDeadDomain(currentUrl, deadNav[0], getProxyIdentity(siteConfig));
            // Corroborate-then-persist to the negative cache (.dnsnegcache with
            // --dns-cache → cross-scan skip; else in-memory). Chrome resolves via
            // the possibly-flaky SYSTEM resolver, so its ERR_NAME_NOT_RESOLVED may
            // be a glitch on a LIVE host. Re-confirm via the reliable --dns
            // resolver and cache ONLY if it ALSO returns a definitive NXDOMAIN.
            // ERR_ADDRESS_UNREACHABLE is routing (the host resolves), so the
            // resolve succeeds and it's correctly not cached. Fire-and-forget:
            // off the critical path; saveDiskCache flushes on exit.
            // Not for a proxied site: the corroborating resolve runs locally, so it
            // would leak the hostname AND could confirm "dead" for a host that is only
            // unresolvable from here. Leave it reported but uncached.
            if (dnsPrecheckEnabled && !needsProxy(siteConfig) && deadNav[0] === 'ERR_NAME_NOT_RESOLVED') {
              let navHost = '';
              try { navHost = new URL(currentUrl).hostname; } catch {}
              if (navHost && !/^[\d.:]+$|^\[/.test(navHost) && !dnsNegativeCache.has(navHost)) {
                dnsResolver.resolveHost(navHost, dnsPrecheckTimeoutMs).then(
                  () => { /* reliable resolver resolves it — system-resolver glitch, do NOT cache */ },
                  (e) => {
                    const code = (e && (e.code || e.message)) || '';
                    if (isNonExistenceError(code)) {
                      dnsNegativeCacheSet(navHost, code);
                      recordDeadDomain(navHost, code, getProxyIdentity(siteConfig));
                      if (forceDebug) console.log(formatLogMessage('debug', `Dead domain confirmed by --dns resolver (${code}) — caching ${navHost} (skips next run with --dns-cache)`));
                    }
                  }
                ).catch(() => {});
              }
            }
          }
          throw err;
        }
      }
      }

      // Targeted clicks: after load, click configured CSS selectors in order
      // (e.g. a movie link, then a play button) to reach content via organic
      // navigation/gesture instead of a direct deep-load (which some sites
      // JS-redirect away). The request interceptor stays attached, so the
      // post-click page's requests flow into the same filterRegex/dig matching.
      // Reuses realistic_click for a genuine trusted gesture. Runs before the
      // delay/interact phase so those operate on the resulting page.
      if (Array.isArray(siteConfig.click_elements) && siteConfig.click_elements.length > 0 && page && !page.isClosed()) {
        // If ghost-cursor is enabled for this site (cursor_mode:"ghost" or
        // --ghost-cursor), route the targeted clicks through it — Bezier travel
        // to the element + realistic press — matching the interact phase.
        // Injected so interaction.js needn't require ghost-cursor.js (circular).
        // Falls back to performTargetedClicks' humanClick/el.click when ghost is
        // off or the package isn't installed (resolveGhostCursorConfig → null).
        let ghostClicker = null;
        const tcGhostCfg = resolveGhostCursorConfig(siteConfig, globalGhostCursor, forceDebug);
        if (tcGhostCfg) {
          const tcCursor = createGhostCursor(page, { forceDebug });
          if (tcCursor) {
            ghostClicker = (x, y) => ghostClick(tcCursor, { x, y }, {
              hesitate: tcGhostCfg.hesitate,
              page,
              realistic: siteConfig.realistic_click === true,
              forceDebug
            });
          }
        }
        try {
          await performTargetedClicks(page, siteConfig.click_elements, {
            realistic: siteConfig.realistic_click === true,
            waitMs: Math.min(Number(siteConfig.click_wait) || 5000, Math.floor(timeout / 2)),
            ghostClick: ghostClicker,
            forceDebug
          });
        } catch (clickErr) {
          if (forceDebug) console.log(formatLogMessage('debug', `${INTERACTION_TAG} click_elements phase failed for ${currentUrl}: ${clickErr.message}`));
        }
      }

      const delayMs = siteConfig.delay || TIMEOUTS.DEFAULT_DELAY;

      // Optimized delays for Puppeteer 23.x performance
      const isFastSite = timeout <= TIMEOUTS.FAST_SITE_THRESHOLD;
      const networkIdleTime = TIMEOUTS.NETWORK_IDLE;  // Balanced: 2s for reliable network detection
      const networkIdleTimeout = Math.min(timeout / 2, TIMEOUTS.NETWORK_IDLE_MAX);  // Balanced: 10s timeout
      // Post-networkidle delay cap. Default (2s) keeps fast sites fast. Opt
      // in with `delay_uncapped: true` to honor the configured `delay` up to
      // half the per-URL timeout — useful for sites with setTimeout-deferred
      // lazy ad/tracker loaders (weather.com, cbssports.com class) where
      // late requests fire well past the 2s window. See also the per-URL
      // drainPendingNetTools() which awaits in-flight dig/whois handlers
      // before the matchedDomains snapshot regardless of this flag.
      const actualDelay = siteConfig.delay_uncapped === true
        ? Math.min(delayMs, Math.floor(timeout / 2))
        : Math.min(delayMs, TIMEOUTS.NETWORK_IDLE);
      // Surface the clamp — otherwise `delay: 48000` silently running as 29000
      // (timeout/2) looks like the flag was ignored. The per-URL budget already
      // reserves the full `delay`, so the lever to honor it is a larger timeout.
      if (forceDebug && actualDelay < delayMs) {
        const ceiling = siteConfig.delay_uncapped === true ? 'timeout/2; raise timeout to lift' : 'default 2s cap; set delay_uncapped:true to lift';
        console.log(formatLogMessage('debug', `delay ${delayMs}ms clamped to ${actualDelay}ms (${ceiling}) for ${currentUrl}`));
      }

      // Build delay promise (networkIdle + delay + optional flowProxy delay)
      const delayPromise = (async () => {
        if (page && !page.isClosed()) {
          try {
            await page.waitForNetworkIdle({
              idleTime: networkIdleTime,
              timeout: networkIdleTimeout
            });
          } catch (networkIdleErr) {
            if (forceDebug) console.log(formatLogMessage('debug', `Network idle wait failed: ${networkIdleErr.message}`));
          }
        }
        await fastTimeout(actualDelay);
        if (flowproxyDetection) {
          const additionalDelay = Math.min(siteConfig.flowproxy_additional_delay || 3000, 3000);
          if (forceDebug) console.log(formatLogMessage('debug', `Applying flowProxy additional delay: ${additionalDelay}ms`));
          await fastTimeout(additionalDelay);
        }
      })();

      // Build interaction promise — runs concurrently with delay
      const interactPromise = (async () => {
        if (!(interactEnabled && !disableInteract)) return;
        if (forceDebug) console.log(formatLogMessage('debug', `interaction simulation enabled for ${currentUrl}`));

        // Mark page as processing during interactions
        updatePageUsage(page, true);
        // Work-aware ceiling (scales with click count / realistic_click /
        // intensity) instead of a flat 15s, which truncated high-click
        // popunder configs mid-pass. Single source of truth shared with
        // interaction.js's own internal hard cap so the two can't disagree.
        const INTERACTION_HARD_TIMEOUT = computeInteractionCeilingMs(interactionConfig);

        // Capture-and-clear timer wrapper — same fix as cdp.js (0772ccd) and
        // the per-URL grace (577ad66). The 3 inline Promise.race patterns
        // below previously used `new Promise((_, reject) => setTimeout(...))`
        // without capturing the timer ID, leaking the 15s timer + closure on
        // reject every time interaction completed inside the cap (the common
        // case). Centralizing avoids the same mistake recurring across the
        // ghost-cursor / fallback / standard branches.
        const raceWithTimer = (promise, msg) => {
          let t;
          return Promise.race([
            promise,
            new Promise((_, reject) => { t = setTimeout(() => reject(new Error(msg)), INTERACTION_HARD_TIMEOUT); })
          ]).finally(() => clearTimeout(t));
        };

        // Check if ghost-cursor mode is enabled for this site
        const ghostConfig = resolveGhostCursorConfig(siteConfig, globalGhostCursor, forceDebug);

        try {
          if (ghostConfig) {
            // Ghost-cursor mode: Bezier-based mouse movements
            if (forceDebug) console.log(formatLogMessage('debug', `${GHOST_CURSOR_TAG} Using ghost-cursor for ${currentUrl}`));
            const cursor = createGhostCursor(page, { forceDebug });
            if (cursor) {
              await raceWithTimer((async () => {
                const viewport = page.viewport() || { width: 1200, height: 800 };
                const ghostDuration = ghostConfig.duration || 2000;
                const ghostStart = Date.now();
                const ghostTimeLeft = () => ghostDuration - (Date.now() - ghostStart);

                // Honor interact_click_count in ghost mode too (built-in default
                // is 3 — ad SDKs often swallow the 1st/2nd click as warmup). Same
                // default + 20-cap as the built-in content-click path. 0 when
                // element clicks are disabled.
                const ghostClickCount = interactionConfig.includeElementClicks
                  ? Math.min(Math.max(Number(siteConfig.interact_click_count) || 3, 1), 20)
                  : 0;
                // Reserve part of the duration budget for those clicks so the
                // movement loop doesn't consume all of ghost_cursor_duration.
                // Capped at half the budget so movement still happens; raise
                // ghost_cursor_duration to fit more clicks.
                const clickReserveMs = Math.min(ghostClickCount * 600, ghostDuration * 0.5);

                // Time-based Bezier mouse movements — runs for the unreserved budget
                while (ghostTimeLeft() > 200 + clickReserveMs) {
                  const toX = Math.floor(Math.random() * (viewport.width - 100)) + 50;
                  const toY = Math.floor(Math.random() * (viewport.height - 100)) + 50;
                  await ghostMove(cursor, toX, toY, {
                    moveSpeed: ghostConfig.moveSpeed,
                    overshootThreshold: ghostConfig.overshootThreshold,
                    forceDebug
                  });
                  if (ghostTimeLeft() > 100 + clickReserveMs) {
                    await new Promise(r => setTimeout(r, 25 + Math.random() * 75));
                  }
                }
                if (ghostTimeLeft() > 100 && Math.random() < 0.3) {
                  await ghostRandomMove(cursor, { forceDebug });
                }
                // interact_click_count clicks, each to a fresh content-zone point.
                // The time guard stops early if the budget runs out (raise
                // ghost_cursor_duration for more).
                for (let gc = 0; gc < ghostClickCount && ghostTimeLeft() > 100; gc++) {
                  const clickX = Math.floor(viewport.width * 0.2 + Math.random() * viewport.width * 0.6);
                  const clickY = Math.floor(viewport.height * 0.2 + Math.random() * viewport.height * 0.6);
                  await ghostClick(cursor, { x: clickX, y: clickY }, {
                    hesitate: ghostConfig.hesitate,
                    page,
                    realistic: siteConfig.realistic_click === true,
                    forceDebug
                  });
                }
                if (interactionConfig.includeScrolling) {
                  await performPageInteraction(page, currentUrl, {
                    ...interactionConfig,
                    mouseMovements: 0,
                    includeElementClicks: false
                  }, forceDebug);
                }
              })(), 'ghost-cursor interaction hard timeout');
            } else {
              if (forceDebug) console.log(formatLogMessage('debug', '[ghost-cursor] Falling back to built-in mouse'));
              await raceWithTimer(performPageInteraction(page, currentUrl, interactionConfig, forceDebug), 'interaction hard timeout');
            }
          } else {
            // Standard built-in mouse interaction
            await raceWithTimer(performPageInteraction(page, currentUrl, interactionConfig, forceDebug), 'interaction hard timeout');
          }
        } catch (interactTimeoutErr) {
          if (forceDebug) console.log(formatLogMessage('debug', `${INTERACTION_TAG} Aborted after ${INTERACTION_HARD_TIMEOUT}ms: ${interactTimeoutErr.message}`));
        }
      })();

      // Run delay and mouse interaction concurrently — mouse moves while page settles
      await Promise.all([delayPromise, interactPromise]);

      // Use fast timeout helper for consistent Puppeteer 23.x compatibility

      // Handle reloads - use force reload mechanism if forcereload is enabled
      // Mark page as processing during reloads
      updatePageUsage(page, true);

      const totalReloads = (siteConfig.reload || 1) - 1; // Subtract 1 because initial load counts as first
      
      // Enhanced forcereload logic: support boolean or domain array
      let useForceReload = false;
      if (siteConfig.forcereload === true) {
        // Original behavior: force reload for all URLs
        useForceReload = true;
      } else if (Array.isArray(siteConfig.forcereload)) {
        // Input validation: filter out invalid entries
        const validDomains = siteConfig.forcereload.filter(domain => {
          if (typeof domain !== 'string') {
            if (forceDebug) {
              console.log(formatLogMessage('debug', `Invalid forcereload entry (not string): ${typeof domain} - ${JSON.stringify(domain)}`));
            }
            return false;
          }
          
          if (domain.trim() === '') {
            if (forceDebug) {
              console.log(formatLogMessage('debug', `Invalid forcereload entry (empty string)`));
            }
            return false;
          }
          
          return true;
        });
        
        if (validDomains.length === 0) {
          if (forceDebug) {
            console.log(formatLogMessage('debug', `No valid domains in forcereload array for ${currentUrl}`));
          }
          useForceReload = false;
        } else {
        // New behavior: force reload only for matching domains
        const currentDomain = safeGetDomain(currentUrl, true); // Get full hostname
        const currentRootDomain = safeGetDomain(currentUrl, false); // Get root domain
        
        useForceReload = validDomains.some(domain => {
          // Enhanced domain cleaning: handle protocols, ports, paths, and normalize case
          let cleanDomain = domain.trim();
          cleanDomain = cleanDomain.replace(/^https?:\/\//, '');  // Remove protocol
          cleanDomain = cleanDomain.replace(/:\d+$/, '');         // Remove port (e.g., :8080)
          cleanDomain = cleanDomain.replace(/\/.*$/, '');         // Remove path
          cleanDomain = cleanDomain.toLowerCase();               // Normalize case
          
          // Additional validation: basic domain format check
          if (!/^[a-z0-9.-]+$/.test(cleanDomain)) {
            if (forceDebug) {
              console.log(formatLogMessage('debug', `Skipping invalid domain format in forcereload: ${domain} -> ${cleanDomain}`));
            }
            return false;
          }
          
          // Check if current URL matches this domain
          // Support both exact hostname match and subdomain match
          if (currentDomain.toLowerCase() === cleanDomain || currentRootDomain.toLowerCase() === cleanDomain) {
            return true;
          }
          
          // Check if current hostname ends with the domain (subdomain match)
          if (currentDomain.toLowerCase().endsWith('.' + cleanDomain)) {
            return true;
          }
          
          return false;
        });
        }
        
        if (forceDebug && useForceReload) {
          console.log(formatLogMessage('debug', `Force reload enabled for ${currentUrl} - matches domain in forcereload list`));
        } else if (forceDebug && validDomains.length > 0) {
          console.log(formatLogMessage('debug', `Force reload not applied for ${currentUrl} - no domain match in [${validDomains.join(', ')}]`));
        }
      }
      // If forcereload is not specified, false, or any other value, useForceReload remains false
      
      if (useForceReload && forceDebug) {
        console.log(formatLogMessage('debug', `Using force reload mechanism for all ${totalReloads + 1} reload(s) on ${currentUrl}`));
      }
      
      for (let i = 1; i <= totalReloads; i++) {
  // Check browser health before attempting reload
  try {
    // browserInstance, not the shared `browser`: after a restart the shared ref
    // points at a fresh, healthy browser, so an in-flight URL whose own browser
    // was just killed read "healthy" and ploughed through every remaining
    // reload instead of breaking out (and the converse -- a momentarily busy
    // replacement aborting reloads for a URL that was fine).
    const browserHealthy = await isQuicklyResponsive(browserInstance, 2000);
    if (!browserHealthy) {
      if (forceDebug) {
        console.log(formatLogMessage('debug', `Browser unresponsive before reload #${i}, skipping remaining reloads`));
      }
      console.warn(`Browser unresponsive before reload #${i}, skipping remaining reloads`);
      break;
    }
  } catch (healthErr) {
    console.warn(`Browser health check failed before reload #${i}: ${healthErr.message}`);
    break;
  }
        // Check if page is still valid before attempting reload
        let pageStillValid = false;
        try {
    // Add timeout to page validity check
    await Promise.race([
      page.evaluate(() => true),
      new Promise((_, reject) => 
        setTimeout(() => reject(new Error('Page validity check timeout')), 3000)
      )
    ]);
          pageStillValid = true;
        } catch (validityCheck) {
          console.warn(`Page invalid before reload #${i}, skipping remaining reloads`);
          break;
        }
        
        // Use comprehensive cleanup from browserhealth module
        await cleanupPageBeforeReload(page, forceDebug);
        
        // Add stabilization delay after cleanup
        await fastTimeout(1000);

        if (siteConfig.clear_sitedata === true) {
          try {
            // Default reload clear is quick mode (cookies + cache +
            // localStorage + sessionStorage — the storage layers where
            // session-cap tracking typically lives). Sites that put their
            // session cap in IndexedDB / WebSQL / service workers can opt
            // into a full clear-per-reload via clear_sitedata_full_on_reload.
            // Costs ~100-500ms extra per reload and may unregister a
            // service worker the page depends on; off by default.
            const fullOnReload = siteConfig.clear_sitedata_full_on_reload === true;
            const clearResult = await clearSiteData(page, currentUrl, forceDebug, !fullOnReload);
            if (forceDebug) console.log(formatLogMessage('debug', `Cleared site data (${fullOnReload ? 'full' : 'quick'}) before reload #${i} for ${currentUrl}`));
          } catch (reloadClearErr) {
            if (forceDebug) console.log(formatLogMessage('debug', `${CLEAR_SITEDATA_TAG} Before reload failed for ${currentUrl}`));
          }
          // The clear above removed the cookies seeded for the first load, so
          // re-seed them -- otherwise the reload hits the gate
          // un-authenticated and measures something different from load #1.
          // reportErrors=false: the initial seed already logged any config
          // problem, and repeating it once per reload is just noise.
          await applySiteCookies(page, siteConfig, currentUrl, forceDebug, false);
        }
        
      let reloadSuccess = false;

      // page.reload() can't carry a referer; when referrer_headers is set,
      // re-navigate to the current URL with it so referer-gated embeds keep
      // serving across the reload:N loop (the initial goto carries the referer,
      // but reload() drops it). Nav-only scope — subresources keep their normal
      // page-origin referer (unlike setExtraHTTPHeaders, which would force the
      // referer onto every request and can break embeds whose subresources
      // expect own-origin). A static referrer_headers string is identical each
      // reload; random/mixed modes pick a fresh value per reload.
      const reloadReferer = siteConfig.referrer_headers
        ? getReferrerForUrl(currentUrl, siteConfig.referrer_headers, siteConfig.referrer_disable, forceDebug)
        : '';
      const reloadOrReferredGoto = (opts) => reloadReferer
        ? page.goto(page.url(), { ...opts, referer: reloadReferer })
        : page.reload(opts);

  // Skip force reload if browser seems unhealthy
  const skipForceReload = i > 2; // After 2 attempts, skip force reload
      
      if (useForceReload && !reloadSuccess && !skipForceReload) {
        // Attempt force reload: disable cache, reload, re-enable cache
          try {
          // Local race-with-timer helper — capture-and-clear pattern from
          // cdp.js / interact (6ad36e7). Without this, every successful
          // setCacheEnabled() left an 8s setTimeout running with closure
          // on `reject` (2 leaks per reload cycle × N reload cycles).
          const raceWithTimer = (promise, msg, ms) => {
            let t;
            return Promise.race([
              promise,
              new Promise((_, reject) => { t = setTimeout(() => reject(new Error(msg)), ms); })
            ]).finally(() => clearTimeout(t));
          };

          // Timeout-protected cache disable
          await raceWithTimer(page.setCacheEnabled(false), 'Cache disable timeout', 8000);

            // Use networkidle2 for force reload to better detect when page is actually loaded
            await reloadOrReferredGoto({ waitUntil: 'networkidle2', timeout: Math.min(timeout, 15000) });

          // Timeout-protected cache enable
          await raceWithTimer(page.setCacheEnabled(true), 'Cache enable timeout', 8000);
         
          reloadSuccess = true;
            if (forceDebug) console.log(formatLogMessage('debug', `Force reload #${i} completed for ${currentUrl}`));

          } catch (forceReloadErr) {
            // Don't warn for timeouts on problematic sites, just fall back silently
            if (forceDebug || !forceReloadErr.message.includes('timeout')) {
              console.warn(messageColors.warn(`[force reload #${i} failed] ${currentUrl}: ${forceReloadErr.message} - falling back to standard reload`));
            }
          reloadSuccess = false; // Ensure we try standard reload
        }
      }
      
      // Fallback to standard reload if force reload failed or wasn't attempted
      if (!reloadSuccess) {
        try {
            // FIX: Check page state before reload validation
            if (page.isClosed()) {
              throw new Error('Page closed before reload check');
            }

            const canReload = await page.evaluate(() => {
              return !!(document && document.body);
            }).catch(() => false);
            
            if (!canReload) {
              throw new Error('Page document invalid for reload');
            }

            // Use networkidle2 with reasonable timeout
      // Use simpler reload for problematic pages
      const reloadOptions = i > 1 
        ? { waitUntil: 'domcontentloaded', timeout: 10000 }  // Simpler after failures
        : { waitUntil: 'networkidle2', timeout: 15000 };     // Full wait first time
      
      await reloadOrReferredGoto(reloadOptions);
            
          if (forceDebug) console.log(formatLogMessage('debug', `Standard reload #${i} completed for ${currentUrl}`));
        } catch (standardReloadErr) {
            // Categorize errors into expected vs unexpected
            const isExpectedError = standardReloadErr.message.includes('timeout') ||
                                   standardReloadErr.message.includes('detached Frame') ||
                                   standardReloadErr.message.includes('Attempted to use detached') ||
                                   standardReloadErr.message.includes('Navigating frame was detached') ||
                                   standardReloadErr.message.includes('document invalid') ||
                                   standardReloadErr.message.includes('Page document invalid');
            
            if (!isExpectedError) {
              // Only warn for truly unexpected errors
              console.warn(messageColors.warn(`[standard reload #${i} failed] ${currentUrl}: ${standardReloadErr.message}`));
            } else if (forceDebug) {
              // Expected errors only shown in debug mode
              console.log(formatLogMessage('debug', `[reload #${i}] Expected error for ${currentUrl}: ${standardReloadErr.message}`));
            }
          
          // Check if this is a persistent failure that should skip remaining reloads
            const isPersistentFailure = standardReloadErr.message.includes('detached Frame') ||
                                     standardReloadErr.message.includes('Attempted to use detached') ||
                                     standardReloadErr.message.includes('Navigating frame was detached') ||
                                     standardReloadErr.message.includes('document invalid') ||
                                     standardReloadErr.message.includes('net::ERR_') ||
                                     standardReloadErr.message.includes('Protocol error') ||
                                       standardReloadErr.message.includes('Page crashed');
          
          if (isPersistentFailure) {
            const remainingReloads = totalReloads - i;
            if (remainingReloads > 0 && forceDebug) {
              console.log(formatLogMessage('debug', `Persistent failure detected - skipping ${remainingReloads} remaining reload(s) for ${currentUrl}`));
            }
            // Break out of reload loop to move to next URL faster
            break;
          }
            // For navigation timeouts, we can continue - the page might still be partially loaded
            // Don't break the loop for simple timeouts
          }
        }

      // Post-reload interaction: trigger onclick ad scripts (Monetag etc.)
      // Each reload gives a fresh session with a new random ad domain —
      // without clicks the SDK never fires and we miss those domains.
      if (interactEnabled && !page.isClosed()) {
        try {
          // Brief wait for ad scripts to re-register after reload
          await fastTimeout(800);
          // Quick mouse moves to build movement score (Monetag tracks this)
          const vp = page.viewport() || { width: 1920, height: 1080 };
          const startX = 200 + Math.floor(Math.random() * (vp.width - 400));
          const startY = 200 + Math.floor(Math.random() * (vp.height - 400));
          await page.mouse.move(startX, startY);
          for (let m = 0; m < 2; m++) {
            const endX = 200 + Math.floor(Math.random() * (vp.width - 400));
            const endY = 200 + Math.floor(Math.random() * (vp.height - 400));
            await humanLikeMouseMove(page, startX, startY, endX, endY, { steps: 3, curve: 0.04, jitter: 1 });
          }
          // Content clicks to trigger document-level onclick handlers.
          // Honor siteConfig.interact_click_count so popunder-discovery configs
          // get the same click volume on every reload, not just the initial load.
          // Omit `clicks` when no override is set so performContentClicks uses
          // its CONTENT_CLICK.CLICK_COUNT default (single source of truth).
          // realistic forwards siteConfig.realistic_click; always passed
          // (defaults to false) so realistic mode applies to every reload's
          // clicks, not just the initial pass.
          const postReloadClickOpts = {
            preDelay: 200,
            forceDebug,
            realistic: !!interactionConfig.realistic
          };
          if (interactionConfig.clickCount) postReloadClickOpts.clicks = interactionConfig.clickCount;
          await performContentClicks(page, postReloadClickOpts);
          if (forceDebug) console.log(formatLogMessage('debug', `Post-reload interaction completed for reload #${i}`));
        } catch (postReloadInteractErr) {
          // Non-critical — continue with remaining reloads
          if (forceDebug) console.log(formatLogMessage('debug', `Post-reload interaction failed: ${postReloadInteractErr.message}`));
        }
      }

      // Only add delay if we're continuing with more reloads
      if (i < totalReloads) {
    // Reduce delay for problematic sites
    const adjustedDelay = i > 1 ? Math.min(TIMEOUTS.DEFAULT_DELAY, 2000) : TIMEOUTS.DEFAULT_DELAY;
    await fastTimeout(adjustedDelay);
      }
    }
    
    // Mark page as idle after all processing complete
    updatePageUsage(page, false);

      if (dryRunMode) {
        // Process dry run results using the module
        const dryRunResult = await processDryRunResults(currentUrl, matchedDomains, page, outputFile, dryRunOutput, forceDebug);

        if (!dryRunResult.success) {
          console.warn(messageColors.warn(`Dry run processing failed for ${currentUrl}: ${dryRunResult.error}`));
        }
        
        // Wait a moment for async nettools/searchstring operations to complete
        // Use fast timeout helper for Puppeteer 22.x compatibility
        await fastTimeout(TIMEOUTS.CURL_HANDLER_DELAY); // Wait for async operations
        await drainPendingNetTools(); // Bounded wait for in-flight dig/whois (race fix)

        return { url: currentUrl, rules: [], success: true, dryRun: true, matchCount: dryRunResult.matchCount };
      } else {
        // Format rules using the output module
        const globalOptions = {
        localhostIP,
        plainOutput,
        adblockRulesMode,
        dnsmasqMode,
        dnsmasqOldMode,
        unboundMode,
        privoxyMode,
        piholeMode,
        forceDebug // so formatDomain can say which keys it refused to emit
      };
        // Drain pending dig/whois handlers BEFORE snapshotting matchedDomains.
        // Without this, late-completing async validations (request fired near
        // end of the delay window, dig still in flight) get orphaned — their
        // addMatchedDomain calls happen but the result has already been
        // returned. Bounded by TIMEOUTS.NETTOOLS_DRAIN_TIMEOUT.
        await drainPendingNetTools();
        const formattedRules = formatRules(matchedDomains, siteConfig, globalOptions);
        
        return {
          url: currentUrl,
          originalUrl: originalRequestedUrl,
          rules: formattedRules,
          success: true,
          finalUrl: finalUrlAfterRedirect || currentUrl,
          redirectDomains: redirectDomainsToExclude,
          matchedRegexes: Array.from(matchedRegexPatterns)
        };
      }
      
    } catch (err) {
      // Detect proxy-specific failures at top level
      if (needsProxy(siteConfig) && err.message) {
        const proxyErrors = [
          'ERR_PROXY_CONNECTION_FAILED',
          'ERR_SOCKS_CONNECTION_FAILED',
          'ERR_TUNNEL_CONNECTION_FAILED',
          'ERR_PROXY_AUTH_UNSUPPORTED',
          'ERR_PROXY_AUTH_REQUESTED',
          'ERR_SOCKS_CONNECTION_HOST_UNREACHABLE',
          'ERR_PROXY_CERTIFICATE_INVALID',
          'ERR_NO_SUPPORTED_PROXIES'
        ];
        const proxyErr = proxyErrors.find(e => err.message.includes(e));
        if (proxyErr) {
          const info = getProxyInfo(siteConfig);
          console.error(formatLogMessage('error', `${PROXY_TAG} ${proxyErr} — proxy: ${info} — URL: ${currentUrl}`));
          console.error(formatLogMessage('error', `${PROXY_TAG} ${describeProxyFailureCause()}`));
        }
      }

      // Only restart for truly fatal browser errors
      const isFatalError = CRITICAL_BROWSER_ERRORS.some(errorType => 
        err.message.includes(errorType)
      ) && !err.message.includes('timeout') && !err.message.includes('Navigation');
      
      if (isFatalError) {
        console.error(formatLogMessage('error', `Fatal browser error on ${currentUrl}: ${err.message}`));
      return { 
        url: currentUrl, 
        rules: [], 
        success: false, 
        needsImmediateRestart: true,
        error: `Fatal error: ${err.message}`,
        errorType: 'fatal'
      };
    }
         
      // For other errors, preserve any matches we found before the error.
      // Drain pending nettools first so dig/whois handlers scheduled DURING
      // the failed navigation get a chance to add to matchedDomains before
      // the partial-success snapshot — same race as the success path.
      await drainPendingNetTools();
      if (matchedDomains && (matchedDomains.size > 0 || (matchedDomains instanceof Map && matchedDomains.size > 0))) {
        const globalOptions = {
          localhostIP,
          plainOutput,
          adblockRulesMode,
          dnsmasqMode,
          dnsmasqOldMode,
          unboundMode,
          privoxyMode,
          piholeMode,
          forceDebug // so formatDomain can say which keys it refused to emit
        };
        const formattedRules = formatRules(matchedDomains, siteConfig, globalOptions);
        if (forceDebug) console.log(formatLogMessage('debug', `Saving ${formattedRules.length} rules despite page load failure`));
        return {
          url: currentUrl,
          originalUrl: originalRequestedUrl,
          rules: formattedRules,
          success: false,
          hasMatches: true,
          finalUrl: finalUrlAfterRedirect || currentUrl,
          redirectDomains: redirectDomainsToExclude,
          matchedRegexes: Array.from(matchedRegexPatterns)
        };
      }
      
      if (siteConfig.screenshot === true && page) {
        const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
        const safeUrl = currentUrl.replace(/https?:\/\//, '').replace(/[^a-zA-Z0-9]/g, '_');
        const filename = `${safeUrl}-${timestamp}.jpg`;
        try {
          await page.screenshot({ path: filename, type: 'jpeg', fullPage: true });
          if (forceDebug) console.log(formatLogMessage('debug', `Screenshot saved: ${filename}`));
        } catch (screenshotErr) {
          console.warn(messageColors.warn(`[screenshot failed] ${currentUrl}: ${screenshotErr.message}`));
        }
      }
      return { 
        url: currentUrl, 
        rules: [], 
        success: false,
        finalUrl: finalUrlAfterRedirect || currentUrl,
        redirectDomains: redirectDomainsToExclude
      };
    } finally {
      // Guaranteed resource cleanup - this runs regardless of success or failure

      // Scope seeded cookies to this url entry. One browser serves the whole
      // run and no per-site context is created, so a cookie set here would
      // otherwise be inherited by any LATER site on the same host that never
      // asked for it -- changing what that page serves, silently. Runs in the
      // finally so a failed/timed-out URL cannot leak them either.
      if (page && seededCookies && seededCookies.length) {
        try { await removeCookies(page, seededCookies, forceDebug); } catch (_) {}
      }

      // Same scoping for seeded localStorage: it persists per-origin in the
      // userDataDir for the whole run, so a later site on the same host would
      // silently inherit it. Runs while the page is still open (it closes
      // further down this finally) so CDP still has a live target. Deliberately
      // NOT gated on page.isClosed(): removeStorage drops the refcount before it
      // touches the browser, and skipping the call on a dead page would retain
      // the key forever so no later URL could ever release it.
      if (seededLocalStorage && seededLocalStorage.length && seededStorageScope) {
        try { await removeStorage(page, seededLocalStorage, seededStorageScope, forceDebug); } catch (_) {}
      }

      // Flip the popup-capture race-window guard first so any in-flight
      // 'targetcreated' handler that resolves after this point sees the
      // flag and bails (closing its own popup if it managed to fetch one).
      urlFinished = true;

      // Popup capture teardown (opt-in via siteConfig.capture_popups). Each
      // entry is either the browser.off('targetcreated', ...) deregistration
      // or a per-popup (clearTimeout + popupPage.close) cleanup. Iterate even
      // if one fails so the rest still run.
      if (popupCleanups.length) {
        for (const cleanup of popupCleanups) {
          try { cleanup(); } catch (_) {}
        }
        popupCleanups.length = 0;
      }

      // Disconnect VPN for this site
      if (siteConfig.vpn) {
        const vpnDown = wgDisconnect(siteConfig, forceDebug);
        if (vpnDown.tornDown && forceDebug) {
          console.log(formatLogMessage('debug', `${VPN_TAG} WireGuard interface torn down for ${currentUrl}`));
        }
      } else if (siteConfig.openvpn) {
        const ovpnDown = ovpnDisconnect(siteConfig, forceDebug);
        if (ovpnDown.tornDown && forceDebug) {
          console.log(formatLogMessage('debug', `${VPN_TAG} OpenVPN connection torn down for ${currentUrl}`));
        }
      }

      // Mark the page idle as teardown starts. This used to sit INSIDE the
      // `if (cdpSessionManager)` below, which has nothing to do with page
      // usage: cdpSessionManager stays null until the CDP setup at ~3410, while
      // updatePageUsage(page, true) already fired at ~3250, so a URL that threw
      // between those two lines left the page flagged isProcessing forever. The
      // page is normally closed further down this finally, which hides it --
      // but if that close also fails, the page lingers flagged, and both
      // cleanup paths in lib/browserhealth.js now refuse to reclaim an
      // actively-processing page. Clearing it unconditionally removes the
      // window rather than teaching the cleanups to second-guess the flag.
      if (page && !page.isClosed()) {
        updatePageUsage(page, false);
      }

      if (cdpSessionManager) {
        await cdpSessionManager.cleanup();
      }
      
      if (page && !page.isClosed()) {
        // Clear page resources before closing
        try {
          await page.evaluate(() => {
            if (window.gc) window.gc(); // Force garbage collection if available
          });
        } catch (gcErr) { /* ignore */ }

        // Force screenshot — always capture regardless of success/failure
        if (siteConfig.screenshot === 'force' && page && !page.isClosed()) {
          const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
          const safeUrl = currentUrl.replace(/https?:\/\//, '').replace(/[^a-zA-Z0-9]/g, '_').substring(0, 80);
          const filename = `screenshots/${safeUrl}-${timestamp}.png`;
          try {
            fs.mkdirSync('screenshots', { recursive: true }); // recursive:true is a no-op if it already exists
            await page.screenshot({ path: filename, type: 'png', fullPage: true });
            console.log(formatLogMessage('info', `Screenshot saved: ${filename}`));
          } catch (screenshotErr) {
            console.warn(messageColors.warn(`[screenshot failed] ${currentUrl}: ${screenshotErr.message}`));
          }
        }

        // Out of the keepBrowserOpen branch below: _inFlightPages drives the hang
        // probe, which exists for pages still being processed. A finished page is
        // not in flight, and leaving it in the set under --keep-open meant the
        // probe kept polling pages the scan was done with -- and could strike one
        // out and close it, which is the opposite of what that flag asks for.
        _inFlightPages.delete(page);

        // Detach the reload-loop watcher's listener; no-op if never installed.
        if (reloadLoopWatch) {
          try { reloadLoopWatch.stop(); } catch (_) { /* page already gone */ }
          reloadLoopWatch = null;
        }

        if (!keepBrowserOpen) {
          try {
            untrackPage(page);
            await page.close();
            if (forceDebug) console.log(formatLogMessage('debug', `Page closed for ${currentUrl}`));
          } catch (pageCloseErr) {
            if (forceDebug) console.log(formatLogMessage('debug', `Failed to close page for ${currentUrl}: ${pageCloseErr.message}`));
          }
        }
      }
    }
  }

// Temporarily store the pLimit function
  const originalLimit = limit;

  // Per-site config normalization (always runs, not gated on --validate-config).
  // Catches typo'd keys (whois_terms vs whois) with "did you mean" suggestions
  // and coerces boolean-like values (interact: 1 → interact: true) before any
  // downstream strict-equality check silently treats them as disabled. Mutates
  // each site in place so the rest of the scan sees normalized values.
  // Reports via console.warn so messages surface even when --silent is set.
  for (let i = 0; i < sites.length; i++) {
    const { warnings, errors } = normalizeSiteConfig(sites[i], i);
    for (const e of errors) console.warn(messageColors.error('⚠ ' + e));
    for (const w of warnings) console.warn(messageColors.warn('⚠ [config] ' + w));
  }

  // V8 Optimization: Calculate total URLs first to pre-allocate array
  let totalUrls = 0;
  for (const site of sites) {
    const urlsToProcess = Array.isArray(site.url) ? site.url : [site.url];
    totalUrls += urlsToProcess.length;
  }
  
  // Pre-allocate array with exact size to prevent multiple reallocations
  const allTasks = new Array(totalUrls);
  let taskIndex = 0;
  
  // Populate the pre-allocated array
  for (const site of sites) {
    const urlsToProcess = Array.isArray(site.url) ? site.url : [site.url];
    for (const url of urlsToProcess) {
      allTasks[taskIndex++] = {
        url,
        // Default userAgent to 'chrome' when a site doesn't set one. Without
        // it the browser sends its bundled default UA, which literally
        // contains "HeadlessChrome" (verified, both headless modes) — an
        // instant automation tell. Defaulting here (rather than at launch)
        // activates the whole coherent path, since UA-string spoofing, the
        // navigator/webdriver/plugins/userAgentData JS masking, the Sec-CH-UA
        // request headers, and the curl content-fetch UA all gate on
        // config.userAgent. Placing 'chrome' BEFORE the spread means an
        // explicit site value wins — including userAgent:false / null to opt
        // out and scan with the raw headless UA.
        config: { userAgent: 'chrome', ...site, _originalUrl: url },
        taskId: taskIndex - 1 // For tracking
      };
    }
  }

  // Stable key for grouping tasks onto one browser instance. This used to be
  // getProxyInfo(), which is a DISPLAY string rendering credentials as a
  // literal '[redacted]@' -- so two sites differing only in PASSWORD shared a
  // key, shared a batch, and the second's traffic went through the first's
  // relay under the first's credentials. socks-relay keys its relays on the
  // full credential set precisely to stop that; grouping here on a redacted
  // string undid it one layer up. getProxyIdentity carries the password as a
  // hash. It is never printed (it holds the username verbatim) -- the display
  // form stays getProxyInfo(), tracked separately in currentProxyLabel.
  //
  // Memoised per task config. Each task owns its own config object (built at
  // flatten time), so this is one parse+hash per task rather than one per
  // comparison in the sort and the boundary scan below.
  const proxyKeyCache = new Map();
  const proxyKeyFor = (siteConfig) => {
    let key = proxyKeyCache.get(siteConfig);
    if (key === undefined) {
      key = getProxyIdentity(siteConfig);
      proxyKeyCache.set(siteConfig, key);
    }
    return key;
  };

  // Sort tasks so proxy groups are contiguous — direct connections first, then each proxy
  allTasks.sort((a, b) => proxyKeyFor(a.config).localeCompare(proxyKeyFor(b.config)));

  // Batch boundaries: at most RESOURCE_CLEANUP_INTERVAL urls, and NEVER
  // spanning two proxy identities. A batch used to be a fixed-size slice while
  // only its FIRST task decided the browser's --proxy-server, which is
  // browser-wide -- so any proxy group whose size was not a multiple of the
  // interval put its tail in the same batch as the next group's head, and
  // those urls were scanned through the wrong proxy. Direct sorts first (''),
  // so the common shape was proxied urls fetched with no proxy at all, which
  // leaks the host IP that configuring one exists to hide, while the scan
  // still reported them Loaded. Measured on config-admiral-m.json (49 urls, so
  // one batch at the default interval of 80): the relay started, no
  // --proxy-server reached the launch args, and the 14 urls of the two proxied
  // sites were fetched direct. Also measured synthetically, one direct site and
  // one proxied: at --cleanup-interval 2 the upstream logged 0 authentications,
  // at 1 it logged 7.
  //
  // Boundaries are precomputed rather than cut inside the loop so the batch
  // count is known up front -- the progress and hang-check lines report
  // N/total, and deriving that from a fixed stride would now be wrong.
  const batchBounds = [];
  for (let i = 0; i < totalUrls; ) {
    const key = proxyKeyFor(allTasks[i].config);
    let end = Math.min(i + RESOURCE_CLEANUP_INTERVAL, totalUrls);
    for (let j = i + 1; j < end; j++) {
      if (proxyKeyFor(allTasks[j].config) !== key) { end = j; break; }
    }
    batchBounds.push([i, end]);
    i = end;
  }
  const strideBatches = Math.ceil(totalUrls / RESOURCE_CLEANUP_INTERVAL);
  if (forceDebug && batchBounds.length > strideBatches) {
    console.log(formatLogMessage('debug', `${batchBounds.length} batches instead of ${strideBatches}: ${batchBounds.length - strideBatches} extra browser restart(s) so each batch carries a single proxy`));
  }

  // Pre-start local no-auth SOCKS5 relays for any authenticated socks5://
  // upstreams. Done once here (the only async step) so getProxyArgs stays a
  // sync lookup in the per-batch browser-launch path. Chromium can't auth
  // SOCKS5; the relay does the upstream auth transparently.
  try {
    const relayCount = await prepareSocksRelays(sites, forceDebug);
    if (relayCount > 0 && !silentMode) {
      console.log(messageColors.processing(`Started ${relayCount} SOCKS5 auth relay(s)`));
    }
  } catch (relayErr) {
    console.warn(formatLogMessage('proxy', `SOCKS5 relay setup failed: ${relayErr.message}`));
  }

  let results = [];
  let processedUrlCount = 0;
  let urlsSinceLastCleanup = 0;

  // --- one retry pass, for URLs that never got a fair attempt ---------------
  // Tasks are collected as they fail (see isRetryableFailure) and run once more
  // after the last batch, as extra entries appended to allTasks/batchBounds --
  // so the existing loop body runs them, rather than a second copy of it. A URL
  // that SUCCEEDED is never re-scanned, and neither is one whose failure the
  // retry cannot change; the hung-batch path already keeps the results of URLs
  // that completed inside the hung batch, so only the stragglers come back.
  const retryQueue = [];
  let retryPassQueued = false;

  // Appends the retry pass and returns whether it did. Called from the loop's
  // own CONDITION, which is what makes a single pass over a growing bounds list
  // work: when batchIndex reaches the end, this runs, appends, and returns true
  // so the loop continues into the appended batches. Putting it at the end of
  // the body instead would be skipped by the body's `continue` paths -- one of
  // which is the pre-flight skip, i.e. exactly the case this exists for.
  const maybeQueueRetryPass = () => {
    if (retryPassQueued || retryQueue.length === 0) return false;
    retryPassQueued = true;

    // Drop the superseded failure entries. This is HYGIENE, not arithmetic, and
    // mutation-testing is what established the difference: removing this line
    // leaves every check green, because `successfulPageLoads` counts r.success
    // and `pagesWithMatches` counts r.success || r.hasMatches -- a stale FAILURE
    // adds to neither, and it carries rules: [] so processResults sees nothing.
    // It is kept so `results` holds one entry per URL rather than a failure the
    // run went on to disprove, which any future consumer reading per-URL
    // outcomes would otherwise trip over.
    results = results.filter(r => !r.__retryRequeued);
    // This one IS arithmetic: these URLs were counted as processed when they
    // failed and are about to be counted again, so the hang check's
    // `Processed: X/55` would otherwise run past the total.
    processedUrlCount = Math.max(0, processedUrlCount - retryQueue.length);

    // Same single-proxy-per-batch rule the main bounds follow, so a retry batch
    // cannot straddle two proxies and force a browser restart mid-batch.
    retryQueue.sort((a, b) => proxyKeyFor(a.config).localeCompare(proxyKeyFor(b.config)));
    const start = allTasks.length;
    for (const task of retryQueue) allTasks.push(task);
    for (let i = start; i < allTasks.length; ) {
      let end = Math.min(i + RESOURCE_CLEANUP_INTERVAL, allTasks.length);
      const key = proxyKeyFor(allTasks[i].config);
      for (let j = i + 1; j < end; j++) {
        if (proxyKeyFor(allTasks[j].config) !== key) { end = j; break; }
      }
      batchBounds.push([i, end]);
      i = end;
    }

    if (!silentMode) {
      console.log(formatLogMessage('info', `Retrying ${retryQueue.length} URL(s) that never got a fair attempt (shed batch or hung batch); URLs that already succeeded are not re-scanned`));
    }
    return true;
  };
  
  if (!silentMode && totalUrls > 0) {
    console.log(`\n${messageColors.processing('Processing')} ${totalUrls} URLs with TRUE concurrency ${effectiveConcurrency}...`);
    // Twice the interval, not once: a restart happens at the start of a batch that
    // is not the last one, so it takes three batches before any occurs. With
    // `totalUrls > interval` this line promised restarts for a two-batch run that
    // could never have one.
    if (totalUrls > RESOURCE_CLEANUP_INTERVAL * 2) {
      console.log(messageColors.processing('Browser will restart every') + ` ~${RESOURCE_CLEANUP_INTERVAL} URLs to free resources`);
    }
  }

 // Track domain timeout counts — skip domain after 3 failures
 const domainTimeoutCounts = new Map();
 const DOMAIN_TIMEOUT_THRESHOLD = 3;

 // Enhanced hang detection with browser restart recovery
 let currentBatchInfo = { batchStart: 0, batchSize: 0, batchIndex: 0, totalBatches: batchBounds.length };
 let lastProcessedCount = 0;
 let hangCheckCount = 0;
 let forceRestartFlag = false; // Flag to trigger restart on next iteration
 // Largest per-URL timeout budget seen across tasks. The hang-check restart
 // scales to this so it can't false-fire on a legitimately-slow config (high
 // delay × reload × interact) whose per-URL budget exceeds a flat threshold —
 // the emergency restart should only fire once the per-URL timeout ITSELF has
 // had its chance and failed (a true browser hang).
 let maxPerUrlTimeoutMs = 0;

 // Precomputed colored '[HANG CHECK]' subsystem prefix. formatLogMessage
 // only colors the [severity] tag; the '[HANG CHECK]' substring was
 // sitting plain inside the message string. Colored once at function
 // entry so the interval callback doesn't re-colorize per tick.
 const HANG_CHECK_TAG = messageColors.processing('[HANG CHECK]');

 // Idle-hang watchdog. Runs only while the scan is stalled (no URL completing).
 // The probe distinguishes a HUNG renderer from one that's merely NAVIGATING,
 // which is the key to probing aggressively without false-kills:
 //   - evaluate resolves            -> 'alive'      -> reset strikes
 //   - evaluate rejects fast (e.g. "Execution context destroyed" mid goto/
 //     reload)                       -> 'navigating' -> inconclusive: neither
 //                                                      strike nor reset, so a
 //                                                      navigation can NEVER trip
 //                                                      the kill regardless of cadence
 //   - no response within the cap    -> 'hung'       -> strike
 // PAGE_HANG_STRIKES_TO_KILL consecutive HUNG probes force-close the page, so the
 // stuck task's awaits reject and its batch completes instead of waiting out the
 // full per-URL ceiling. Parallel, guarded against overlap; zero overhead off a stall.
 let _hangProbeInProgress = false;
 const probeInFlightPagesForHang = async () => {
   if (_hangProbeInProgress || _inFlightPages.size === 0) return;
   _hangProbeInProgress = true;
   try {
     await Promise.all([..._inFlightPages.entries()].map(async ([page, info]) => {
       if (page.isClosed()) { _inFlightPages.delete(page); return; }
       let verdict;
       try {
         verdict = await Promise.race([
           page.evaluate(() => true).then(() => 'alive', () => 'navigating'),
           new Promise(r => setTimeout(() => r('hung'), PAGE_HANG_PROBE_TIMEOUT_MS)),
         ]);
       } catch { verdict = 'hung'; }
       if (verdict === 'alive') { info.unresponsiveStrikes = 0; return; }
       if (verdict === 'navigating') return; // context destroyed mid-nav — not a hang; don't strike or reset
       // verdict === 'hung' — renderer gave no response within the cap
       info.unresponsiveStrikes++;
       if (info.unresponsiveStrikes >= PAGE_HANG_STRIKES_TO_KILL) {
         console.log(formatLogMessage('warn', `${HANG_CHECK_TAG} Force-closing hung page after ${info.unresponsiveStrikes} unresponsive probes: ${info.url}`));
         _inFlightPages.delete(page);
         page.close().catch(() => {}); // stuck task's awaits reject -> task errors -> batch completes
       }
     }));
   } finally {
     _hangProbeInProgress = false;
   }
 };

 const hangDetectionInterval = setInterval(() => {
   // Progress check, counter, and forceRestartFlag MUST run regardless of
   // debug mode — previously the entire body was gated on forceDebug, which
   // made hang recovery a debug-only feature even though the restart
   // machinery exists for production scans. Only the verbose diagnostic
   // logs stay debug-gated; the "no progress" warning and the
   // "triggering restart" error are user-visible recovery events.
   if (processedUrlCount === lastProcessedCount) {
     hangCheckCount++;
     if (forceDebug) {
       console.log(formatLogMessage('warn', `${HANG_CHECK_TAG} No progress for ${hangCheckCount * 30}s`));
     }
     // The faster 15s probe interval below does surgical per-page recovery; this
     // 30s interval owns only the slower nuclear-restart escalation. Deadline-
     // aware: the restart only fires once the stall has OUTLASTED the heaviest
     // in-flight per-URL budget (+ grace) — i.e. the per-URL timeout itself had
     // its chance and failed, a true hang. A flat threshold (the old 2.5min)
     // false-fires on legitimately-slow configs (high delay × reload × interact)
     // whose per-URL budget exceeds it, restarting the browser mid-work. Floor
     // at 150s so light configs behave exactly as before.
     // +45s buffer covers the per-URL 8s orphan grace + the 30s tick granularity + slack.
     const restartAfterMs = Math.max(150000, maxPerUrlTimeoutMs + 45000);
     if (hangCheckCount * 30000 >= restartAfterMs) {
       console.log(formatLogMessage('error', `${HANG_CHECK_TAG} No progress for ${Math.round(hangCheckCount * 30)}s (past the ${Math.round(restartAfterMs / 1000)}s per-URL budget). Triggering emergency browser restart.`));
       forceRestartFlag = true; // Set flag instead of exiting
       hangCheckCount = 0; // Reset counter for next cycle
     }
   } else {
     hangCheckCount = 0;
   }
   lastProcessedCount = processedUrlCount;

   // Debug-only diagnostic snapshot
   if (forceDebug) {
     // Real batch numbers, not batchStart/interval: batches are cut at proxy
     // boundaries so they are no longer a fixed stride apart.
     const currentBatch = currentBatchInfo.batchIndex + 1;
     const totalBatches = currentBatchInfo.totalBatches || 1;
     console.log(formatLogMessage('debug', `${HANG_CHECK_TAG} Processed: ${processedUrlCount}/${totalUrls} URLs, Batch: ${currentBatch}/${totalBatches}, Current batch size: ${currentBatchInfo.batchSize}`));
     console.log(formatLogMessage('debug', `${HANG_CHECK_TAG} URLs since cleanup: ${urlsSinceLastCleanup}, Recent failures: ${results.slice(-3).filter(r => !r.success).length}/3`));
   }
 }, 30000);
 // Don't keep the event loop alive solely for the hang-check interval — the
 // clearInterval calls at the normal-exit and error paths already cover the
 // cleanup, this is belt-and-suspenders in case a future refactor moves them.
 hangDetectionInterval.unref();

 // Fast surgical recovery on its own 15s cadence (the 30s interval above owns
 // the slower nuclear-restart escalation). Probes in-flight pages only while
 // progress is stalled and force-closes confirmed-hung ones; clears strikes when
 // progress resumes so a fresh stall starts from zero. Starts at -1 so the very
 // first window is grace (processedUrlCount begins at 0).
 let lastProbeCount = -1;
 const pageHangProbeInterval = setInterval(() => {
   if (processedUrlCount === lastProbeCount) {
     probeInFlightPagesForHang(); // fire-and-forget; self-guarded against overlap
   } else {
     for (const info of _inFlightPages.values()) info.unresponsiveStrikes = 0;
   }
   lastProbeCount = processedUrlCount;
 }, PAGE_HANG_PROBE_INTERVAL_MS);
 pageHangProbeInterval.unref();

 // Process URLs in batches with exception handling
 let siteGroupIndex = 0;
 let currentProxyKey = '';  // Track active proxy config — '' means direct connection
 // Redacted display form of currentProxyKey, kept separately because the key
 // itself holds the proxy username in cleartext and this one gets logged.
 let currentProxyLabel = 'direct';
 // Map of site-config object -> index in sites[], built once. Per-batch
 // grouping below uses this for O(1) lookup instead of sites.indexOf which
 // walked the array per task (batch=80 * sites=20 was ~1600 cmps per batch).
 const configToIndex = new Map();
 for (let i = 0; i < sites.length; i++) configToIndex.set(sites[i], i);
 try {
   for (let batchIndex = 0; batchIndex < batchBounds.length || maybeQueueRetryPass(); batchIndex++) {
    const [batchStart, batchEnd] = batchBounds[batchIndex];
    const currentBatch = allTasks.slice(batchStart, batchEnd);


    // Group tasks by their source site configuration for window cleanup.
    // Single get-or-set replaces has + get + set (one Map lookup not two).
    // The `?? -1` preserves the old `sites.indexOf` semantics for a task
    // whose config isn't in sites[] — that case shouldn't happen, but if
    // it ever does the routing stays identical to the prior code's
    // 'site_-1' bucket rather than silently shifting to 'site_undefined'.
    const tasksBySite = new Map();
    for (let i = 0; i < currentBatch.length; i++) {
      const task = currentBatch[i];
      const siteKey = `site_${configToIndex.get(task.config) ?? -1}`;
      let arr = tasksBySite.get(siteKey);
      if (!arr) tasksBySite.set(siteKey, arr = []);
      arr.push(task);
    }
    
    // IMPROVED: Only check health if we have indicators of problems
    let healthCheck = { shouldRestart: false, severity: 'none', reason: null };
    const recentResults = results.slice(-8); // Check more results for better pattern detection
    // Single-pass count for both failure rate and critical-error tally —
    // was two .filter(...).length calls allocating two intermediate arrays.
    let recentFailures = 0, recentCritical = 0;
    for (let i = 0; i < recentResults.length; i++) {
      const r = recentResults[i];
      if (!r.success) recentFailures++;
      if (r.needsImmediateRestart) recentCritical++;
    }
    const recentFailureRate = recentResults.length > 0 ? recentFailures / recentResults.length : 0;
    const hasHighFailureRate = recentFailureRate > 0.75; // 75% failure threshold (more conservative)
    const hasCriticalErrors = recentCritical > 2;
    
    // Only run health checks when we have STRONG indicators of problems
    if (urlsSinceLastCleanup > 15 && (
        (hasHighFailureRate && recentResults.length >= 5) ||  // Need sufficient sample size
        hasCriticalErrors ||
        urlsSinceLastCleanup > RESOURCE_CLEANUP_INTERVAL * 0.9  // Very close to cleanup limit
    )) {
     try {
       // Race the health check against a 30s timeout. Attach .catch on the
       // health promise itself so that if the timeout wins, the still-running
       // monitorBrowserHealth's eventual rejection doesn't surface as an
       // unhandledRejection warning.
       const healthPromise = monitorBrowserHealth(browser, {}, {
         siteIndex: batchIndex,
         totalSites: batchBounds.length,
         urlsSinceCleanup: urlsSinceLastCleanup,
         cleanupInterval: RESOURCE_CLEANUP_INTERVAL,
         forceDebug,
         silentMode
       });
       healthPromise.catch(() => {});
       // Capture-and-clear timer pattern (cdp.js 0772ccd, interact 6ad36e7) —
       // when healthPromise wins the race, the inline setTimeout would
       // otherwise hold reject's closure for the full 30s grace window.
       let healthTimer;
       try {
         healthCheck = await Promise.race([
           healthPromise,
           new Promise((_, reject) => { healthTimer = setTimeout(() => reject(new Error('Health check timeout')), 30000); })
         ]);
       } finally {
         if (healthTimer) clearTimeout(healthTimer);
       }
     } catch (healthError) {
       // A probe that cannot answer within 30s means a wedged browser, and this branch
       // always said "assuming restart needed" while the verdict it built restarted
       // nothing -- first because the prose matched no pattern, then because it carried
       // no severity. Now it says and does the same thing.
       console.log(formatLogMessage('warn', `[HEALTH CHECK] Timeout after 30s, restarting the browser`));
       healthCheck = { shouldRestart: true, severity: 'critical', reason: 'Health check timeout' };
     }
    } else if (forceDebug && urlsSinceLastCleanup > 10) {
      console.log(formatLogMessage('debug', `Skipping health check: failure rate ${Math.round(recentFailureRate * 100)}%, critical errors: ${hasCriticalErrors ? 'yes' : 'no'}`));
    }

    const batchSize = currentBatch.length;
    
    // Update hang detection info
    currentBatchInfo = { batchStart, batchSize, batchIndex, totalBatches: batchBounds.length };

    // Check if processing this entire site would exceed cleanup interval OR health check suggests restart
    const wouldExceedLimit = urlsSinceLastCleanup + batchSize >= Math.min(RESOURCE_CLEANUP_INTERVAL, 100);
    const isNotLastBatch = batchEnd < totalUrls;
    // IMPROVED: More restrictive health-based restart conditions
    // Branch on the severity browserhealth reports, not on its prose. This used to
    // read `reason.includes('Critical') || reason.includes('disconnected')`, which
    // acted on 2 of the 9 verdicts that function emits: it ignored "Browser
    // connectivity lost - WebSocket/CDP failure" (the browser is gone), and ignored
    // `Browser health: critical` because assessment.overall is lowercase and the
    // pattern wanted a capital C. The user still saw "Browser restart needed before
    // site (N/M): ..." printed by the monitor, and then no restart happened.
    // 'scheduled' stays excluded here because the interval logic below owns it.
    const shouldRestartFromHealth = healthCheck.shouldRestart && healthCheck.severity === 'critical';
    
    // Restart conditions split into hang recovery vs proactive triggers.
    // Hang recovery (forceRestartFlag set by 2.5-min HANG CHECK or a per-URL
    // timeout) bypasses the gate below — a confirmed hang needs immediate restart
    // even if we just cleaned up.
    //
    // The proactive gate was `urlsSinceLastCleanup > 8`, described as anti-thrash.
    // It could not do that job: batches are RESOURCE_CLEANUP_INTERVAL wide, so the
    // counter at a boundary always EQUALS the configured interval, and the 8 simply
    // voided every interval of 8 or less — `resource_cleanup_interval: 1` announced
    // a restart every URL and then never performed one. Anti-thrash is already
    // wouldExceedLimit's job: it fires only once the configured interval is
    // reached. What remains here is the real precondition — something must have
    // been processed since the last cleanup, which is what keeps the first
    // boundary (counter 0) from restarting a browser that has done nothing.
    //
    // hasHighFailureRate is computed (and still used for the health-check
    // gate above) but intentionally NOT folded into proactiveRestart:
    // wouldExceedLimit is always true at every batch boundary with the
    // default RESOURCE_CLEANUP_INTERVAL == batch size, so the high-failure-
    // rate branch was dead code reached only at the same boundary that
    // wouldExceedLimit already triggers. If failure-rate ever needs to
    // interrupt mid-cleanup-interval, that requires interrupting the
    // running Promise.all — a real behavior change, not an OR addition.
    const hangRecoveryRestart = forceRestartFlag;
    const proactiveRestart = (wouldExceedLimit || shouldRestartFromHealth) && urlsSinceLastCleanup > 0;
    if ((hangRecoveryRestart || proactiveRestart) && isNotLastBatch) {
      let restartReason = 'Unknown';
      if (forceRestartFlag) {
        restartReason = 'Emergency restart due to 2.5-minute hang detection';
        forceRestartFlag = false; // Reset the flag
      } else if (shouldRestartFromHealth) {
        restartReason = healthCheck.reason;
      } else if (wouldExceedLimit) {
        restartReason = `Processed ${urlsSinceLastCleanup} URLs (scheduled maintenance)`;
      }

      if (!silentMode) {
        console.log(`\n${messageColors.fileOp('🔄 Browser restart triggered:')} ${restartReason}`);
      }
      
      // NEW: Clear request cache during browser restart to ensure fresh session
      if (smartCache && cacheRequests) {
        const requestCacheStats = smartCache.getRequestCacheStats();
        if (requestCacheStats.enabled && requestCacheStats.size > 0) {
          const clearedCount = smartCache.clearRequestCache();
          if (forceDebug) {
            console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Cleared ${clearedCount} request cache entries during browser restart`));
          }
        }
      }

      try {
        await handleBrowserExit(browser, {
          forceDebug,
          timeout: 10000,
          exitOnFailure: false,
          cleanTempFiles: true
        });

        // Clean up the specific user data directory
        if (userDataDir) await cleanupUserDataDir(userDataDir, forceDebug);

        // Additional cleanup for any remaining Chrome processes
        if (removeTempFiles) {
          await cleanupChromeTempFiles({
            includeSnapTemp: true,
            forceDebug
          });
        }

      } catch (browserCloseErr) {
        if (forceDebug) console.log(formatLogMessage('debug', `Browser cleanup warning: ${browserCloseErr.message}`));
      }

      // Create new browser for next batch (preserve current proxy config)
      const restartProxyArgs = currentProxyKey ? getProxyArgs(currentBatch[0].config, forceDebug) : [];
      browser = await createBrowser(restartProxyArgs);
      if (forceDebug) console.log(formatLogMessage('debug', `New browser instance created for batch ${batchIndex + 1}`));
      
      // Reset cleanup counter and add delay
      urlsSinceLastCleanup = 0;
      await fastTimeout(TIMEOUTS.BROWSER_STABILIZE_DELAY);
    }

    // --- Proxy-aware browser restart ---
    // --proxy-server is browser-wide, so if the batch needs a different proxy we must restart
    const batchProxyKey = proxyKeyFor(currentBatch[0].config);
    if (batchProxyKey !== currentProxyKey) {
      const debug = forceDebug || currentBatch[0].config.proxy_debug || currentBatch[0].config.socks5_debug;
      if (debug) {
        const from = currentProxyLabel;
        const to = batchProxyKey ? getProxyInfo(currentBatch[0].config) : 'direct';
        // Two upstreams that differ only in credentials render identically
        // here, because the display form redacts them -- say so, rather than
        // print `X → X` and read as a spurious restart.
        const why = from === to ? ' (same host, different credentials)' : '';
        console.log(formatLogMessage('proxy', `Switching proxy: ${from} → ${to}${why}`));
      }

      try {
        await handleBrowserExit(browser, {
          forceDebug, timeout: 10000, exitOnFailure: false,
          cleanTempFiles: true
        });
        if (userDataDir) await cleanupUserDataDir(userDataDir, forceDebug);
      } catch (proxyRestartErr) {
        if (forceDebug) console.log(formatLogMessage('debug', `Proxy switch browser cleanup: ${proxyRestartErr.message}`));
      }

      const proxyArgs = batchProxyKey ? getProxyArgs(currentBatch[0].config, forceDebug) : [];

      // Pre-flight: verify proxy is reachable before launching browser.
      // Retried, because this one connect decides the fate of the WHOLE batch
      // below -- see PROXY_PREFLIGHT_ATTEMPTS.
      if (proxyArgs.length > 0) {
        const health = await testProxy(currentBatch[0].config, 5000, PROXY_PREFLIGHT_ATTEMPTS);
        if (!health.reachable) {
          const info = getProxyInfo(currentBatch[0].config);
          console.error(formatLogMessage('error', `${PROXY_TAG} Unreachable: ${info} — ${health.error}`));
          console.error(formatLogMessage('error', `${PROXY_TAG} Skipping ${currentBatch.length} URL(s) in this batch`));
          const skipResults = currentBatch.map(task => ({
            success: false, url: task.url, rules: [],
            error: `Proxy unreachable: ${health.error}`
          }));
          if (!retryPassQueued) {
            // Shed before a browser was even launched, so these URLs have not
            // been attempted at all -- the clearest case for a second look.
            for (let i = 0; i < currentBatch.length; i++) {
              skipResults[i].__retryRequeued = true;
              retryQueue.push(currentBatch[i]);
            }
          }
          results.push(...skipResults);
          processedUrlCount += currentBatch.length;
          urlsSinceLastCleanup += currentBatch.length;
          continue;
        }
        if (forceDebug) {
          console.log(formatLogMessage('proxy', `Proxy reachable (${health.latencyMs}ms)`));
        }
      }

      browser = await createBrowser(proxyArgs);
      currentProxyKey = batchProxyKey;
      currentProxyLabel = batchProxyKey ? getProxyInfo(currentBatch[0].config) : 'direct';
      urlsSinceLastCleanup = 0;
      await fastTimeout(TIMEOUTS.BROWSER_STABILIZE_DELAY);
    }
    
    if (forceDebug) {
      console.log(formatLogMessage('debug', `Processing batch ${batchIndex + 1}: ${batchSize} URL(s) (total processed: ${processedUrlCount})`));
    }
    
    // Log start of concurrent processing for hang detection
    if (forceDebug) {
      console.log(formatLogMessage('debug', `${CONCURRENCY_TAG} Starting ${batchSize} concurrent tasks with limit ${MAX_CONCURRENT_SITES}`));
    }
    
 // Create tasks with timeout protection — skip domains that repeatedly timed out.
 // Wrapped in an outer try/finally so processedUrlCount is incremented exactly
 // once per URL no matter which return/throw path is taken — that turns HANG
 // CHECK's signal from "did the batch finish?" into "did any URL finish?",
 // which is what 30-second tick granularity actually needs.
 // Per-task result stash. The batch timeout below abandons the Promise.all and
 // synthesises an all-failed batch, which used to throw away the rules of every
 // URL that had ALREADY finished successfully -- up to batchSize-1 URLs (batches
 // run to 80) discarded because one straggler hit the 10-min ceiling.
 //
 // Worse than the lost rules: those synthesised 'Batch timeout' errors then fed
 // the domainTimeoutCounts loop below, so a host got +batchSize timeout strikes
 // for ONE hung URL. Past DOMAIN_TIMEOUT_THRESHOLD (3) every remaining URL on
 // that host is skipped for the rest of the scan -- and since a site's `url`
 // array is normally all one host, a single hang blackholed the whole site.
 // Measured on a 6-URL/2-batch repro with one stalling URL: 0 of 6 URLs
 // survived; with this stash, 5 of 6 (only the genuinely hung one failed).
 //
 // Recording each result as it settles lets the timeout branch keep the
 // completed work and synthesise failures only for the URLs that never
 // finished. Orphans that settle after the timeout write here harmlessly: the
 // array is per-batch and is no longer read by then.
 const settledResults = new Array(currentBatch.length);
 const batchTasks = currentBatch.map((task, taskIndex) => originalLimit(async () => {
   try {
     // Short-circuit queued URLs once any URL in this batch has triggered a
     // restart. Without this, the 80-URL batch in the user's hang trace
     // would have to fail one-by-one at 75s each (~25 min total) before
     // the boundary restart could fire. Now: first hang fires the flag,
     // remaining queued URLs return immediately, batch completes, restart.
     if (forceRestartFlag) {
       return { url: task.url, rules: [], success: false, error: 'Browser restart pending', skipped: true };
     }

     try {
       const taskDomain = new URL(task.url).hostname;
       if ((domainTimeoutCounts.get(taskDomain) || 0) >= DOMAIN_TIMEOUT_THRESHOLD) {
         if (!silentMode) console.log(formatLogMessage('info', `Skipping ${task.url} — ${taskDomain} timed out ${DOMAIN_TIMEOUT_THRESHOLD} times`));
         return { url: task.url, rules: [], success: false, error: 'Domain repeatedly timed out', skipped: true };
       }

       // DNS pre-check — fails fast on NXDOMAIN/unresolvable hosts before
       // we pay ~5-15s for Puppeteer navigation + Cloudflare detection.
       // Skips IP literals. Respects an in-memory negative cache so a dead
       // host hit by many URL paths only costs one DNS round-trip per TTL.
       //
       // Uses dns.resolve* (c-ares, async network I/O) NOT dns.lookup
       // (getaddrinfo, libuv threadpool). Under scan concurrency Puppeteer
       // saturates the default 4-slot threadpool with filesystem I/O, so
       // dns.lookup calls sit queued and blow the timeout while never
       // actually starting — wrongly skipping live domains. c-ares isn't
       // threadpool-bound so it's immune to that contention.
       // A PROXIED task is never pre-checked here. This resolve goes through the
       // LOCAL resolver, which both discloses the hostname the proxy exists to hide
       // and answers the wrong question: what resolves from here says nothing about
       // what resolves at the upstream, so a local NXDOMAIN would skip a URL the
       // proxy could have loaded. Chrome's own lookups for these sites are already
       // forced proxy-side by --host-resolver-rules (see proxy_remote_dns in
       // lib/proxy.js), so this was the one path still leaking them.
       // The task's connection MODE ('' when direct), from the same identity
       // function the batch grouping uses, so "same mode" here means "same browser
       // and same credentials" and nothing coarser. Never logged: it carries the
       // proxy username and a password hash (see getProxyIdentity in lib/proxy.js).
       const taskMode = proxyKeyFor(task.config);
       const taskProxied = taskMode !== '';
       const taskPrecheckable = dnsPrecheckEnabled && taskDomain && !/^[\d.:]+$|^\[/.test(taskDomain);
       // Already proven dead earlier THIS run, by a navigation or a pre-check that
       // used THIS mode -- either a pre-check NXDOMAIN or a navigation hitting
       // ERR_NAME_NOT_RESOLVED / ERR_ADDRESS_UNREACHABLE. Skip the repeat instead of
       // paying another fail-open navigation on a multi-URL dead host (e.g.
       // dlstreams.top?id=39/54/347). Applies to proxied tasks too: the evidence was
       // gathered through their own proxy, so it answers the question being asked.
       // In-scan only (NOT persisted): a nav-level failure could be a resolver
       // glitch on a live host, and a false "dead" must not carry across runs.
       if (taskPrecheckable) {
         const deadReason = _deadByMode.get(`${taskMode}\n${taskDomain}`);
         if (deadReason !== undefined) {
           dnsPrecheckSkips++;
           if (forceDebug) console.log(formatLogMessage('debug', `DNS pre-check: ${taskDomain} already dead this run (${deadReason}) — skipping`));
           return { url: task.url, rules: [], success: false, error: `DNS: ${deadReason}`, skipped: true };
         }
       }
       // Everything below this point is LOCAL-resolver evidence (negative cache,
       // dig/whois positive index, the resolve itself), which a proxied task must
       // neither consult nor create: it would disclose the hostname the proxy exists
       // to hide, and answer the wrong question -- what resolves from here says
       // nothing about what resolves at the upstream, so a local NXDOMAIN would skip
       // a URL the proxy could have loaded. Chrome's own lookups for these sites are
       // already forced proxy-side by --host-resolver-rules (proxy_remote_dns).
       if (taskPrecheckable && taskProxied && forceDebug) {
         console.log(formatLogMessage('debug', `DNS pre-check skipped (proxied site; local resolution would leak the hostname and answer the wrong question): ${taskDomain}`));
       }
       if (taskPrecheckable && !taskProxied) {
         const cached = dnsNegativeCache.get(taskDomain);
         if (cached && Date.now() - cached.timestamp < DNS_NEGATIVE_CACHE_TTL_MS) {
           dnsPrecheckSkips++;
           if (forceDebug) console.log(formatLogMessage('debug', `DNS pre-check (cached): ${taskDomain} — ${cached.error}`));
           return { url: task.url, rules: [], success: false, error: `DNS: ${cached.error}`, skipped: true };
         }
         // Positive-resolution shortcut: dig or whois has already proven this
         // hostname live within their 36h cache TTL (populated either by an
         // earlier URL this run or by --dns-cache disk-load from a prior run).
         // Order matters -- negative cache (5min TTL, fresher data) wins
         // first, then this 36h-TTL positive index, then the actual resolve.
         if (domainKnownToResolve(taskDomain)) {
           dnsPositiveSkips++;
           dnsPositiveSkippedHosts.add(taskDomain);
           if (forceDebug) console.log(formatLogMessage('debug', `DNS pre-check skipped (dig/whois cache confirms resolution): ${taskDomain}`));
           // Fall through to navigation -- pre-check "passed" by proxy.
         } else if (dnsBreaker.isTripped()) {
           // Resolver is in a refusal storm — pre-checking is futile and only
           // adds load. Skip the resolve and proceed to navigation (same effect
           // as a fail-open); no breaker record since no resolve happened.
           if (forceDebug) console.log(formatLogMessage('debug', `DNS pre-check suspended (resolver circuit open) — proceeding: ${taskDomain}`));
         } else {
         try {
           // Rotates the lead nameserver per attempt and retries once on a
           // transient error; rejects with the final error (code intact) on
           // failure. See lib/dns.js.
           await dnsResolver.resolveHost(taskDomain, dnsPrecheckTimeoutMs);
           dnsBreaker.record(false); // resolved OK — resolver healthy
         } catch (dnsErr) {
           const errCode = dnsErr.code || dnsErr.message || 'DNS resolve failed';
           // Only a definitive "host does not exist / has no address" answer
           // (ENOTFOUND/ENODATA) justifies dropping the URL. A resolver-level
           // failure (EREFUSED/ESERVFAIL/ETIMEOUT/ECONNREFUSED/timeout) says
           // nothing about whether the domain is live — fail open: don't cache,
           // don't skip, let it proceed to real browser navigation (a genuinely
           // dead host still fails fast there).
           if (isNonExistenceError(errCode)) {
             dnsBreaker.record(false); // resolver answered NXDOMAIN — healthy
             dnsNegativeCacheSet(taskDomain, errCode);
             recordDeadDomain(taskDomain, errCode, taskMode);
             dnsPrecheckSkips++;
             if (forceDebug) console.log(formatLogMessage('debug', `DNS pre-check failed: ${taskDomain} — ${errCode}`));
             return { url: task.url, rules: [], success: false, error: `DNS: ${errCode}`, skipped: true };
           }
           dnsBreaker.record(true); // resolver error — counts toward tripping the circuit
           if (forceDebug) console.log(formatLogMessage('debug', `DNS pre-check inconclusive (${errCode}) for ${taskDomain} — proceeding (resolver issue, not a dead host)`));
         }
         } // close the resolve `else` (domainKnownToResolve / circuit-open shortcuts above)
       }
     } catch {}

     // Per-URL timeout so a single hung processUrl can't block the batch
     // forever. Scaled from siteConfig.timeout + (delay + interaction) ×
     // (1 + reload) + 30s headroom, with a 75s floor.
     //
     // The (1 + reload) multiplier was missing from the previous formula
     // (13dd4fa) — `reload: 4` configs perform 5 total cycles (initial +
     // 4 reloads), each with its own delay + interaction overhead, so the
     // 80s ceiling for the user's lean config (timeout:35000, delay:15000,
     // reload:4) fired DURING the 3rd reload while the orphan still had
     // 2 more cycles + drain to go — far longer than the 8s grace could
     // bridge. Multiplying by cycle count brings the ceiling above the
     // legitimate work envelope.
     const reloadCount = task.config.reload || 0;
     // Interaction overhead per cycle must match interaction.js's actual
     // ceiling, which is now work-aware (high interact_click_count /
     // realistic_click configs legitimately run far longer than the old flat
     // 15s). Compute the same value here so the per-URL ceiling stays above
     // the real interaction envelope and can't fire mid-pass. Zero when
     // interaction is disabled for this task (no interaction cost to budget).
     const interactionOnForTask = task.config.interact === true && !disableInteract;
     const INTERACTION_OVERHEAD_MS = interactionOnForTask
       ? computeInteractionCeilingMs(createInteractionConfig(task.url, task.config))
       : 0;
     // click_elements runs ONCE after load (before the delay/interact/reload
     // phases): N selectors, each a settle/nav wait (click_wait, capped at
     // timeout/2 — mirror the call site) plus ~2s for scroll + the click action
     // (ghost Bezier travel is the slowest). Budget it so a heavy click chain
     // can't trip the per-URL ceiling before the work that follows it. Not
     // multiplied by reloadCount — the click phase is one-time.
     const clickEls = Array.isArray(task.config.click_elements)
       ? task.config.click_elements.filter(s => typeof s === 'string' && s.trim())
       : [];
     const clickWaitMs = clickEls.length
       ? Math.min(Number(task.config.click_wait) || 5000, Math.floor((task.config.timeout || 35000) / 2))
       : 0;
     const CLICK_ELEMENTS_OVERHEAD_MS = clickEls.length * (clickWaitMs + 2000);
     // flowproxy_detection spends real time on purpose: the handler's rate-limit
     // pause / JS-challenge wait / settle delay (getFlowProxyOverheadMs owns
     // those numbers) plus this file's own post-delay flowProxy wait below. Both
     // sit on the initial-load path, before the reload loop, so like the click
     // phase this is NOT multiplied by reloadCount. Without the term, a config
     // with flowproxy_delay: 120000 could spend ~185s while the hang check's
     // emergency browser restart fired at 150s -- killing a wait the config
     // asked for. Defaults reserve ~55s.
     const FLOWPROXY_OVERHEAD_MS = getFlowProxyOverheadMs(task.config)
       + (task.config.flowproxy_detection === true
           ? Math.min(Number(task.config.flowproxy_additional_delay) || 3000, 3000)
           : 0);
     const PER_URL_TIMEOUT_MS = Math.max(
       75000,
       (task.config.timeout || 35000)
         + ((task.config.delay || 0) + INTERACTION_OVERHEAD_MS) * (1 + reloadCount)
         + CLICK_ELEMENTS_OVERHEAD_MS
         + DIG_RETRY_OVERHEAD_MS  // room for the extended nettools drain under --dig-retry-failed
         + FLOWPROXY_OVERHEAD_MS
         + 30000
     );
     // Feed the hang-check restart so it never escalates before this URL's own
     // timeout could have fired (see maxPerUrlTimeoutMs).
     if (PER_URL_TIMEOUT_MS > maxPerUrlTimeoutMs) maxPerUrlTimeoutMs = PER_URL_TIMEOUT_MS;
     // Grace period after primary timeout — gives the orphan a chance to
     // finish drainPendingNetTools() and emit "Saving N rules despite page
     // load failure" before we abandon its result. Drain typically completes
     // in <1s with cached nettools; 8s is the safety ceiling.
     const PER_URL_GRACE_MS = 8000;
     const PER_URL_TIMEOUT_MARKER = 'PER_URL_TIMEOUT_FIRED';

     const processUrlPromise = processUrl(task.url, task.config, browser);
     let perUrlTimer;
     try {
       return await Promise.race([
         processUrlPromise,
         new Promise((_, reject) => {
           perUrlTimer = setTimeout(() => {
             const e = new Error(`Per-URL timeout (${Math.round(PER_URL_TIMEOUT_MS / 1000)}s)`);
             e.code = PER_URL_TIMEOUT_MARKER;
             reject(e);
           }, PER_URL_TIMEOUT_MS);
         })
       ]);
     } catch (err) {
       if (err && err.code === PER_URL_TIMEOUT_MARKER) {
         forceRestartFlag = true;
         // Log the timeout fire — was invisible before; only ended up in the
         // returned result.error field which is never printed. Makes
         // ceiling-tuning regressions visible without source-reading.
         if (forceDebug) {
           console.log(formatLogMessage('warn', `${err.message} for ${task.url} — orphan in ${PER_URL_GRACE_MS / 1000}s grace`));
         }
         // Grace period — wait briefly for the orphan to drain + recover
         // partial matches. Browser is still in a bad state (we hit the
         // primary ceiling) so the restart still fires either way; only the
         // rules payload differs.
         let graceTimer;
         try {
           const graceResult = await Promise.race([
             processUrlPromise,
             new Promise((_, reject) => {
               // Capture the timer ID so the finally can clear it when the
               // orphan wins the race — otherwise the setTimeout keeps the
               // event loop ref + closure on `reject` alive for the full
               // grace window, even though the race already settled.
               // Same leak pattern fixed in cdp.js (0772ccd) and
               // clear_sitedata (780b443).
               graceTimer = setTimeout(() => reject(new Error('Grace timeout')), PER_URL_GRACE_MS);
             })
           ]);
           if (forceDebug) {
             console.log(formatLogMessage('debug', `Grace recovered ${(graceResult && graceResult.rules ? graceResult.rules.length : 0)} rules for ${task.url}`));
           }
           return { ...graceResult, needsImmediateRestart: true };
         } catch (_) {
           if (forceDebug) {
             console.log(formatLogMessage('warn', `Grace timed out for ${task.url} — discarding orphan`));
           }
           processUrlPromise.catch(() => {});
           return { url: task.url, rules: [], success: false, error: err.message, needsImmediateRestart: true };
         } finally {
           if (graceTimer) clearTimeout(graceTimer);
         }
       }
       throw err;
     } finally {
       if (perUrlTimer) clearTimeout(perUrlTimer);
     }
   } finally {
     // Always count completion — even on unexpected throw — so HANG CHECK's
     // per-tick progress signal stays accurate. Replaces the old
     // `processedUrlCount += batchSize` that ran after the whole batch.
     processedUrlCount++;
   }
 }).then(result => {
   // Fulfilment only -- no onRejected arm, so a throwing task still rejects
   // Promise.all exactly as before (and its .catch below stays the safety net).
   settledResults[taskIndex] = result;
   return result;
 }));
 
 let batchResults;
 // Set by the batch-timeout branch, which restarts the browser itself. Without
 // it the synthesised all-failed batch pushed criticalRestartCount to batchSize,
 // clearing restartThreshold (max(3, batchSize/2)) for any batch of 3+, so the
 // emergency restart below killed the browser the timeout branch had JUST built
 // and made a third. Same double-restart the hang-fallback reset guards against.
 let batchRestartAlreadyDone = false;
 try {
   // Same orphan-promise pattern as the health-check race above: if the
   // 10-min batch timeout wins, the still-running Promise.all keeps going
   // until every batchTask settles. Each individual task is already wrapped
   // in p-limit's error handling so unhandled rejections should not surface,
   // but the .catch is free belt-and-braces against future refactors that
   // change task internals.
   const batchPromise = Promise.all(batchTasks);
   batchPromise.catch(() => {});
   // The 10-min timer must be cleared when the batch wins, or every completed
   // batch leaves one pending -- holding its closure and the event loop. Today
   // process.exit(0) at the end of the scan masks it; the comment there says
   // completion should not DEPEND on that exit, so don't rely on it here.
   let batchTimer;
   batchResults = await Promise.race([
     batchPromise,
     new Promise((_, reject) => { batchTimer = setTimeout(() => reject(new Error('Batch timeout')), 600000); })
   ]).finally(() => clearTimeout(batchTimer));
 } catch (timeoutError) {
   if (timeoutError.message.includes('timeout')) {
     console.log(formatLogMessage('error', `${TIMEOUT_TAG} Batch hung. Restarting browser.`));
     try {
       await handleBrowserExit(browser, { forceDebug, timeout: 5000, exitOnFailure: false });
       if (userDataDir) await cleanupUserDataDir(userDataDir, forceDebug);
       const timeoutProxyArgs = currentProxyKey ? getProxyArgs(currentBatch[0].config, forceDebug) : [];
       browser = await createBrowser(timeoutProxyArgs);
       urlsSinceLastCleanup = 0;
       batchRestartAlreadyDone = true;
       // The browser this flag was asking for now exists, so clear it for the
       // same reason the emergency path does -- otherwise the hang-fallback
       // restart fires a second back-to-back restart on this batch boundary.
       forceRestartFlag = false;
     } catch (restartErr) {
       throw restartErr;
     }
     // Keep whatever already finished; only the URLs still in flight become
     // Batch timeout failures. `undefined` (not falsiness) is the test -- a task
     // can legitimately resolve an object that spreads to {}.
     batchResults = currentBatch.map((task, i) => (
       settledResults[i] !== undefined ? settledResults[i] : {
         success: false, error: 'Batch timeout', needsImmediateRestart: true, url: task.url
       }
     ));
     const recoveredCount = settledResults.filter(r => r !== undefined).length;
     if (recoveredCount > 0 && !silentMode) {
       console.log(formatLogMessage('info', `${TIMEOUT_TAG} Recovered ${recoveredCount}/${currentBatch.length} completed URL(s) from the hung batch`));
     }
   } else {
     throw timeoutError;
   }
 }

    // Track domain timeout counts — skip after threshold
    for (const result of batchResults) {
      if (!result.success && !result.skipped && result.error && result.error.includes('timeout')) {
        try {
          const domain = new URL(result.url).hostname;
          domainTimeoutCounts.set(domain, (domainTimeoutCounts.get(domain) || 0) + 1);
        } catch {}
      }
    }

    // IMPROVED: Much more conservative emergency restart logic
    const criticalRestartCount = batchResults.filter(r => r.needsImmediateRestart).length;
    // Require either:
    // - More than 50% of batch has critical errors, OR
    // - At least 3 critical errors in any size batch
    const restartThreshold = Math.max(3, Math.floor(batchSize * 0.5)); // 50% of batch or min 3
    const needsImmediateRestart = criticalRestartCount >= restartThreshold && criticalRestartCount >= 2;
    
    // Log restart decision for debugging
    if (forceDebug && criticalRestartCount > 0) {
      console.log(formatLogMessage('debug', `Emergency restart decision: ${criticalRestartCount}/${batchSize} critical errors (threshold: ${restartThreshold}, restart: ${needsImmediateRestart ? 'YES' : 'NO'})`));
    }
    
    // Log completion of concurrent processing
    if (forceDebug) {
      console.log(formatLogMessage('debug', `${CONCURRENCY_TAG} Completed ${batchSize} concurrent tasks, ${batchResults.filter(r => r.success).length} successful`));
    }

    // Enhanced error reporting for Puppeteer 23.x
    if (forceDebug) {
      const errorSummary = batchResults.reduce((acc, result) => {
        if (!result.success && result.errorType) {
          acc[result.errorType] = (acc[result.errorType] || 0) + 1;
        }
        return acc;
      }, {});
      
      if (Object.keys(errorSummary).length > 0) {
        console.log(formatLogMessage('debug', `Batch ${batchIndex + 1} error summary:`));
        Object.entries(errorSummary).forEach(([errorType, count]) => {
          console.log(formatLogMessage('debug', `  ${errorType}: ${count} error(s)`));
        });
      }
    }

    // batchResults[i] is currentBatch[i]: batchTasks is built from currentBatch
    // in order, and the hung-batch fallback maps over currentBatch too -- so a
    // failed result can be traced back to its task without carrying an id.
    if (!retryPassQueued) {
      for (let i = 0; i < currentBatch.length; i++) {
        const r = batchResults[i];
        if (r && r.success === false && isRetryableFailure(r.error)) {
          r.__retryRequeued = true;
          retryQueue.push(currentBatch[i]);
        }
      }
    }

    results.push(...batchResults);

    // Perform group window cleanup for completed sites
    for (const [siteKey, siteTasks] of tasksBySite) {
      const siteConfig = siteTasks[0].config; // All tasks in group have same config
      
      if (siteConfig.window_cleanup === true || siteConfig.window_cleanup === "all" || siteConfig.window_cleanup === "realtime") {
        const urlCount = siteTasks.length;
        const groupDescription = `${urlCount} URLs from site group ${++siteGroupIndex}`;
        const cleanupMode = siteConfig.window_cleanup === "realtime" ? true : siteConfig.window_cleanup; // Pass through the exact value, but don't pass "realtime" to group cleanup
        
        try {
          const groupCleanupResult = await performGroupWindowCleanup(browser, groupDescription, forceDebug, cleanupMode);
          if (!silentMode && groupCleanupResult.success && groupCleanupResult.closedCount > 0) {
            const modeText = cleanupMode === "all" ? "(aggressive)" : "(conservative)";
            console.log(`🗑️ Group cleanup: ${groupCleanupResult.closedCount} old windows closed ${modeText} after completing ${groupDescription}`);
            if (groupCleanupResult.mainPagePreserved) {
              console.log(`✅ Main Puppeteer window preserved during cleanup`);
            }
          }
        } catch (groupCleanupErr) {
          if (forceDebug) console.log(formatLogMessage('debug', `Group window cleanup failed: ${groupCleanupErr.message}`));
        }
      }
    }
    
    // processedUrlCount is now incremented per-URL inside the batchTasks
    // wrapper above; no batch-level += batchSize here.
    urlsSinceLastCleanup += batchSize;

    // Force browser restart if any URL had critical errors
    if (needsImmediateRestart && isNotLastBatch && !batchRestartAlreadyDone) {
      if (!silentMode) {
        console.log(`\n${messageColors.fileOp('🔄 Emergency browser restart:')} Critical browser errors detected`);
      }
      
      // NEW: Clear request cache during emergency restart
      if (smartCache && cacheRequests) {
        const requestCacheStats = smartCache.getRequestCacheStats();
        if (requestCacheStats.enabled && requestCacheStats.size > 0) {
          const clearedCount = smartCache.clearRequestCache();
          if (forceDebug) {
            console.log(formatLogMessage('debug', `${SMART_CACHE_TAG} Cleared ${clearedCount} request cache entries during emergency restart`));
          }
        }
      }

      // Force browser restart immediately
      try {
        // Enhanced emergency restart for Puppeteer 23.x
        if (forceDebug) {
          console.log(formatLogMessage('debug', `Emergency restart triggered by errors: ${batchResults.filter(r => r.needsImmediateRestart).map(r => r.error).join(', ')}`));
        }
        
        // Try to gracefully close all pages first
        try {
          const pages = await browser.pages();
          await Promise.all(pages.map(page => page.close().catch(() => {})));
        } catch (pageCloseErr) {
          if (forceDebug) console.log(formatLogMessage('debug', `Page cleanup during emergency restart failed: ${pageCloseErr.message}`));
        }

        await handleBrowserExit(browser, { forceDebug, timeout: 5000, exitOnFailure: false, cleanTempFiles: true });
        if (userDataDir) await cleanupUserDataDir(userDataDir, forceDebug);
        // Additional cleanup after emergency restart
        if (removeTempFiles) {
          await cleanupChromeTempFiles({
            includeSnapTemp: true,
            forceDebug
          });
        }
        browser = await createBrowser(currentProxyKey ? getProxyArgs(currentBatch[0].config, forceDebug) : []);
        urlsSinceLastCleanup = 0; // Reset counter
        // Reset the hang-detection flag too: this restart path is triggered
        // by needsImmediateRestart errors, which the per-URL 75s timeout
        // sets in lockstep with forceRestartFlag. Without this reset, the
        // hang-fallback restart below would fire a SECOND back-to-back
        // browser restart on the same batch boundary.
        forceRestartFlag = false;
        await fastTimeout(TIMEOUTS.EMERGENCY_RESTART_DELAY); // Give browser time to stabilize
      } catch (emergencyRestartErr) {
        if (forceDebug) console.log(formatLogMessage('debug', `Emergency restart failed: ${emergencyRestartErr.message}`));
      }
    }
    // Handle hang detection flag if it's still set (e.g., on last batch where normal restart wouldn't trigger)
    if (forceRestartFlag && batchEnd < totalUrls) {
      console.log(`\n${messageColors.fileOp('🔄 Emergency hang detection restart:')} Browser appears hung, forcing restart`);
      try {
        await handleBrowserExit(browser, { forceDebug, timeout: 5000, exitOnFailure: false, cleanTempFiles: true });
        if (userDataDir) await cleanupUserDataDir(userDataDir, forceDebug);
        browser = await createBrowser(currentProxyKey ? getProxyArgs(currentBatch[0].config, forceDebug) : []);
        urlsSinceLastCleanup = 0;
        forceRestartFlag = false; // Reset flag
        await fastTimeout(TIMEOUTS.EMERGENCY_RESTART_DELAY);
        if (forceDebug) console.log(formatLogMessage('debug', `Emergency hang detection restart completed`));
      } catch (hangRestartErr) {
        if (forceDebug) console.log(formatLogMessage('debug', `Hang detection restart failed: ${hangRestartErr.message}`));
        // Continue anyway - better to try processing remaining URLs than exit
      }
    }
  }
 } catch (processingError) {
   console.log(formatLogMessage('error', `Critical error: ${processingError.message}`));
   clearInterval(hangDetectionInterval);
   clearInterval(pageHangProbeInterval);
   throw processingError;
  }

  // Clear hang detection intervals
  clearInterval(hangDetectionInterval);
  clearInterval(pageHangProbeInterval);

  // === POST-SCAN PROCESSING ===
  // Clean up first-party domains and validate results
  if (!dryRunMode) {
    // Run post-processing ALWAYS (not only when a site has firstParty:false) —
    // it also applies the ignoreDomains safety net + dedup, which a config with
    // no firstParty:false sites still needs. Guarding it skipped that sweep.
    const sitesWithFirstPartyDisabled = sites.filter(site => site.firstParty === false);
    if (forceDebug && sitesWithFirstPartyDisabled.length > 0) {
      console.log(formatLogMessage('debug', `Running post-scan processing for ${sitesWithFirstPartyDisabled.length} sites with firstParty: false`));
    }
    results = processResults(results, sites, { forceDebug, silentMode, ignoreDomains });
  }

  // Handle dry run output file writing
  if (dryRunMode && outputFile && dryRunOutput.length > 0) {
    const writeResult = writeDryRunOutput(outputFile, dryRunOutput, silentMode);
    if (!writeResult.success && forceDebug) {
      console.log(formatLogMessage('debug', `Dry run file write failed: ${writeResult.error}`));
    }
  }

  let outputResult;
  
  // NEW: Clear request cache after processing all sites in the JSON config
  if (smartCache && cacheRequests) {
    const requestCacheStats = smartCache.getRequestCacheStats();
    if (requestCacheStats.enabled && requestCacheStats.size > 0) {
      const clearedCount = smartCache.clearRequestCache();
      if (!silentMode && clearedCount > 0) {
        console.log(`\n${messageColors.cleanup(`🗑️  Cleared request cache: ${clearedCount} entries after JSON processing`)}`);
      }
      if (forceDebug) {
        console.log(formatLogMessage('debug', 
          `${SMART_CACHE_TAG} Request cache cleared after JSON scan completion (hit rate: ${requestCacheStats.hitRate})`
        ));
      }
    }
  }
  
  if (!dryRunMode) {
    // Handle all output using the output module
    const outputConfig = {
      outputFile,
      appendMode,
      compareFile,
      forceDebug,
      showTitles,
      removeDupes: removeDupes && outputFile,
      silentMode,
      dumpUrls,
     adblockRulesLogFile,
     ignoreDomains
  };
  
  outputResult = handleOutput(results, outputConfig);
  
  if (!outputResult.success) {
    console.error(messageColors.error('❌ Failed to write output files'));
    process.exit(1);
  }

  } else {
    // For dry run mode, create a mock output result
    const totalMatches = results.reduce((sum, r) => sum + (r.matchCount || 0), 0);
    outputResult = {
      success: true,
      successfulPageLoads: results.filter(r => r.success).length,
      totalRules: totalMatches
    };
  }

  // Use the success count from output handler
  siteCounter = outputResult.successfulPageLoads;
  
  // Count pages that had matches even if they failed to load completely
  const pagesWithMatches = results.filter(r => r.success || r.hasMatches).length;
  const totalMatches = results.reduce((sum, r) => sum + (r.rules ? r.rules.length : 0), 0);

  // Debug: Show output format being used
  if (forceDebug) {
    const globalOptions = {
      localhostIP,
      plainOutput,
      adblockRules: adblockRulesMode,
      dnsmasq: dnsmasqMode,
      dnsmasqOld: dnsmasqOldMode,
      unbound: unboundMode,
      privoxy: privoxyMode,
      pihole: piholeMode
    };
     console.log(formatLogMessage('debug', `Output format: ${getFormatDescription(globalOptions)}`));
     console.log(formatLogMessage('debug', `Generated ${outputResult.totalRules} rules from ${outputResult.successfulPageLoads} successful page loads`));
     console.log(formatLogMessage('debug', `Performance: ${detectedDomains.size} unique domains cached`));
     // Cloudflare cache statistics
     const cloudflareStats = getCacheStats();
     if (cloudflareStats.size > 0) {
       console.log(formatLogMessage('debug', '=== Cloudflare Cache Statistics ==='));
       console.log(formatLogMessage('debug', `Cache hit rate: ${cloudflareStats.hitRate}, Total hits: ${cloudflareStats.hits}, Misses: ${cloudflareStats.misses}`));
       console.log(formatLogMessage('debug', `Cached detections: ${cloudflareStats.size}`));
     }
     if (cloudflareScanStats.errorPages > 0) {
       console.log(formatLogMessage('debug', `Cloudflare 5xx origin-error pages: ${cloudflareScanStats.errorPages} (no bypass possible — origin unreachable)`));
     }
     if (dnsPrecheckEnabled && (dnsPrecheckSkips > 0 || dnsPositiveSkips > 0)) {
       // Two skip mechanisms, each with its own counter + unique-host count:
       //   - dnsPrecheckSkips:  URLs short-circuited via the NXDOMAIN-cache
       //     (dnsNegativeCache). Unique-host count = dnsNegativeCache.size.
       //   - dnsPositiveSkips:  URLs short-circuited via dig/whois cache
       //     proof of resolution (knownResolvedHostnames index in nettools).
       //     Unique-host count = dnsPositiveSkippedHosts.size (this Set is
       //     populated only on actual skip events, not on every Set add in
       //     nettools, so it's a true per-scan visibility metric).
       const parts = [];
       if (dnsPrecheckSkips > 0) {
         parts.push(`${dnsPrecheckSkips} URL(s) via ${dnsNegativeCache.size} unresolvable host(s)`);
       }
       if (dnsPositiveSkips > 0) {
         parts.push(`${dnsPositiveSkips} URL(s) via ${dnsPositiveSkippedHosts.size} resolved host(s)`);
       }
       console.log(formatLogMessage('debug', `DNS pre-check skipped: ${parts.join(', ')}`));
     }
     // Surface circuit-breaker activity in the end-of-scan summary (each trip
     // also warns in real time). Shown outside forceDebug because a resolver
     // refusal storm is something the operator should know happened.
     const dnsBreakerTrips = dnsBreaker.stats().trips;
     if (dnsBreakerTrips > 0 && !silentMode) {
       console.log(formatLogMessage('info', `DNS pre-check circuit tripped ${dnsBreakerTrips}× this scan (resolver refusal back-off)`));
     }
     // Blocked-pattern hit stats. Surfaces which patterns are actually
     // doing work this scan and (by absence) which are stale enough to
     // prune from config. Top 10 by hit count to keep the log scannable
     // on configs with dozens of patterns; full counts available via
     // _blockedPatternHits if needed for tooling. Fires only when at
     // least one pattern matched -- silent on scans with no blocks.
     if (_blockedPatternHits.size > 0) {
       let totalBlocks = 0;
       for (const n of _blockedPatternHits.values()) totalBlocks += n;
       console.log(formatLogMessage('debug', `${messageColors.blocked('[blocked-stats]')} ${_blockedPatternHits.size} pattern(s) hit ${totalBlocks} time(s) total`));
       const sorted = [..._blockedPatternHits.entries()].sort((a, b) => b[1] - a[1]);
       const top = sorted.slice(0, 10);
       for (const [pattern, hits] of top) {
         console.log(formatLogMessage('debug', `${messageColors.blocked('[blocked-stats]')}   ${hits.toString().padStart(6)} × ${pattern}`));
       }
       if (sorted.length > top.length) {
         console.log(formatLogMessage('debug', `${messageColors.blocked('[blocked-stats]')}   ... and ${sorted.length - top.length} more pattern(s)`));
       }
     }
     // Log smart cache statistics (if cache is enabled)
     // Adblock statistics
     if (adblockEnabled) {
       console.log(formatLogMessage('debug', '=== Adblock Statistics ==='));
       const blockRate = ((adblockStats.blocked / (adblockStats.blocked + adblockStats.allowed)) * 100).toFixed(1);
       console.log(formatLogMessage('debug', `Blocked: ${adblockStats.blocked} requests (${blockRate}% block rate), Allowed: ${adblockStats.allowed}`));

       // Engine-specific stats from the matcher itself. Both engines expose
       // getStats() but with slightly different cache shapes — JS engine
       // tracks urlCacheSize + resultCacheSize separately, rust wrapper
       // tracks a single size. Handle both.
       if (adblockMatcher && typeof adblockMatcher.getStats === 'function') {
         try {
           const es = adblockMatcher.getStats();
           const engine = es.engine || 'js';
           console.log(formatLogMessage('debug', `Engine: ${engine}${es.fromDiskCache ? ' (loaded from disk cache)' : ''}`));
           if (es.cache && (es.cache.hits != null || es.cache.misses != null)) {
             // rust wrapper: single `size`; JS engine: split into urlCacheSize + resultCacheSize
             const sizeDesc = es.cache.size != null
               ? `${es.cache.size}/${es.cache.maxSize}`
               : `url ${es.cache.urlCacheSize}, result ${es.cache.resultCacheSize}, cap ${es.cache.maxSize}`;
             console.log(formatLogMessage('debug', `Matcher cache: ${es.cache.hits} hits / ${es.cache.misses} misses (${es.cache.hitRate}), ${sizeDesc}`));
           }
           if (es.exceptions != null && es.exceptions > 0) {
             console.log(formatLogMessage('debug', `Whitelist exceptions: ${es.exceptions}`));
           }
           if (es.errors != null && es.errors > 0) {
             console.log(formatLogMessage('debug', `Engine errors: ${es.errors}`));
           }
         } catch (_) { /* getStats shape mismatch — don't crash the exit path */ }
       }
     }
    if (smartCache) {
    const cacheStats = smartCache.getStats();  
    console.log(formatLogMessage('debug', '=== Smart Cache Statistics ==='));
    console.log(formatLogMessage('debug', `Runtime: ${cacheStats.runtime}s, Total entries: ${cacheStats.totalCacheEntries}`));
    console.log(formatLogMessage('debug', `Hit Rates - Domain: ${cacheStats.hitRate}, Pattern: ${cacheStats.patternHitRate}`));
    console.log(formatLogMessage('debug', `Response: ${cacheStats.responseHitRate}, NetTools: ${cacheStats.netToolsHitRate}`));
    console.log(formatLogMessage('debug', `Regex compilations saved: ${cacheStats.regexCacheHits}`));
    console.log(formatLogMessage('debug', `Similarity cache hits: ${cacheStats.similarityHits}`));
    }
  }

  // $popup signal report. Printed outside the forceDebug block on purpose: a
  // popup that reached a known popunder endpoint is a finding, not diagnostics,
  // and capture_popups is already opt-in so this cannot appear unasked. The
  // per-pattern breakdown stays behind --debug. Top 10 like blocked-stats, since
  // one popunder chain can hit dozens of patterns.
  if (_popupSignalHits.size > 0) {
    let totalSignals = 0;
    for (const n of _popupSignalHits.values()) totalSignals += n;
    if (!silentMode) {
      console.log(formatLogMessage('info', `${POPUP_TAG} ${_popupSignalHits.size} known popunder pattern(s) reached ${totalSignals} time(s) via popups`));
    }
    if (forceDebug) {
      const sortedSignals = [..._popupSignalHits.entries()].sort((a, b) => b[1] - a[1]);
      const topSignals = sortedSignals.slice(0, 10);
      for (const [pattern, hits] of topSignals) {
        console.log(formatLogMessage('debug', `${POPUP_TAG}   ${hits.toString().padStart(6)} × ${pattern}`));
      }
      if (sortedSignals.length > topSignals.length) {
        console.log(formatLogMessage('debug', `${POPUP_TAG}   ... and ${sortedSignals.length - topSignals.length} more pattern(s)`));
      }
    }
  }

  // Flush any remaining buffered log entries before compression/exit
  flushLogBuffersSync();
  if (_logFlushTimer) {
    clearInterval(_logFlushTimer);
  }

  // Compress log files if --compress-logs is enabled
  if (compressLogs && dumpUrls && !dryRunMode) {
    // Collect all existing log files for compression
    const filesToCompress = [];
    if (debugLogFile && fs.existsSync(debugLogFile)) filesToCompress.push(debugLogFile);
    if (matchedUrlsLogFile && fs.existsSync(matchedUrlsLogFile)) filesToCompress.push(matchedUrlsLogFile);
    if (adblockRulesLogFile && fs.existsSync(adblockRulesLogFile)) filesToCompress.push(adblockRulesLogFile);
    
    if (filesToCompress.length > 0) {
      if (!silentMode) console.log(`\n${messageColors.compression('Compressing')} ${filesToCompress.length} log file(s)...`);
      try {
        // Perform compression with original file deletion
        const results = await compressMultipleFiles(filesToCompress, true);
        
        if (!silentMode) {
          // Report compression results and file sizes
          results.successful.forEach(({ original, compressed }) => {
            console.log(messageColors.success('✅ Compressed:') + ` ${path.basename(original)} → ${path.basename(compressed)}`);
          });
          // Report any compression failures
          if (results.failed.length > 0) {
            results.failed.forEach(({ path: filePath, error }) => {
              console.warn(messageColors.warn(`⚠ Failed to compress ${path.basename(filePath)}: ${error}`));
            });
          }
        }
      } catch (compressionErr) {
        console.warn(formatLogMessage('warn', `Log compression failed: ${compressionErr.message}`));
      }
    }
  }

  // Tear down any remaining VPN interfaces/connections
  wgDisconnectAll(forceDebug);
  ovpnDisconnectAll(forceDebug);

  // Keep browser open if --keep-open flag is set (useful with --headful for inspection)
  if (keepBrowserOpen && !launchHeadless) {
    console.log(messageColors.info('Browser kept open.') + ' Close the browser window or press Ctrl+C to exit.');
    const cleanup = async () => {
      try {
        if (browser.connected) await browser.close();
      } catch {}
      process.exit(0);
    };
    process.on('SIGINT', cleanup);
    process.on('SIGTERM', cleanup);
    await new Promise((resolve) => {
      browser.on('disconnected', resolve);
    });
    process.removeListener('SIGINT', cleanup);
    process.removeListener('SIGTERM', cleanup);
  }

  // Perform comprehensive final cleanup using enhanced browserexit module
  if (forceDebug) console.log(formatLogMessage('debug', `Starting comprehensive browser cleanup...`));

  // Enhanced final validation for Puppeteer 23.x
  try {
    const isStillConnected = browser.connected;
    if (forceDebug) console.log(formatLogMessage('debug', `Browser connection status before cleanup: ${isStillConnected}`));
  } catch (connErr) {
    if (forceDebug) console.log(formatLogMessage('debug', `Browser connection check failed: ${connErr.message}`));
  }

  // Obscura: just disconnect, don't kill — we don't own the browser process
  let cleanupResult;
  if (browser._nwssIsObscura) {
    try { await browser.disconnect(); } catch {}
    cleanupResult = { success: true, browserClosed: true, tempFilesCleanedCount: 0, userDataCleaned: false, errors: [] };
    if (forceDebug) console.log(formatLogMessage('debug', `Disconnected from Obscura (process left running)`));
  } else {
    cleanupResult = await handleBrowserExit(browser, {
      forceDebug,
      timeout: 10000,
      exitOnFailure: true,
      cleanTempFiles: true,
      userDataDir: browser._nwssUserDataDir,
      verbose: !silentMode && removeTempFiles
    });
  }

  if (forceDebug) {
    console.log(formatLogMessage('debug', `Final cleanup results: ${cleanupResult.success ? 'success' : 'failed'}`));
    console.log(formatLogMessage('debug', `Browser closed: ${cleanupResult.browserClosed}, Temp files cleaned: ${cleanupResult.tempFilesCleanedCount || 0}, User data cleaned: ${cleanupResult.userDataCleaned}`));

    if (cleanupResult.errors.length > 0) {
      cleanupResult.errors.forEach(err => console.log(formatLogMessage('debug', `Cleanup error: ${err}`)));
    }
  }

  // Final aggressive cleanup to catch any remaining temp files
  if (forceDebug) console.log(formatLogMessage('debug', 'Performing final aggressive temp file cleanup...'));
  await cleanupChromeTempFiles({
    includeSnapTemp: true,
    forceDebug
  });
  await fastTimeout(TIMEOUTS.BROWSER_STABILIZE_DELAY); // Give filesystem time to sync

  // Calculate timing, success rates, and provide summary information
  if (forceDebug) console.log(formatLogMessage('debug', `Calculating timing statistics...`));
  const endTime = Date.now();
  const durationMs = endTime - startTime;
  const totalSeconds = Math.floor(durationMs / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;

  // Final summary report with timing and success statistics
  // Clean up smart cache (if it exists)
  if (smartCache) {
    smartCache.destroy();
  }
 
  if (!silentMode) {
    if (pagesWithMatches > outputResult.successfulPageLoads) {
      console.log(`\n${messageColors.success(dryRunMode ? 'Dry run completed.' : 'Scan completed.')} ${outputResult.successfulPageLoads} of ${totalUrls} URLs loaded successfully, ${pagesWithMatches} had matches in ${messageColors.timing(`${hours}h ${minutes}m ${seconds}s`)}`);

    } else {
      console.log(`\n${messageColors.success(dryRunMode ? 'Dry run completed.' : 'Scan completed.')} ${outputResult.successfulPageLoads} of ${totalUrls} URLs processed successfully in ${messageColors.timing(`${hours}h ${minutes}m ${seconds}s`)}`);


    }
    if (outputResult.totalRules > 0 && !dryRunMode) {
      console.log(messageColors.success('Generated') + ` ${outputResult.totalRules} unique rules`);
    } else if (outputResult.totalRules > 0 && dryRunMode) {
      console.log(messageColors.success('Found') + ` ${outputResult.totalRules} total matches across all URLs`);
    }
    // --show-dead-domains: list hostnames that didn't resolve / were unreachable
    // this scan (NXDOMAIN/ENODATA + ERR_NAME_NOT_RESOLVED/ERR_ADDRESS_UNREACHABLE).
    // One host per line so it's greppable for pruning; reason in the trailing column.
    if (showDeadDomains) {
      if (_deadDomains.size > 0) {
        console.log(`\n${messageColors.warn(`Dead domains (${_deadDomains.size}) — did not resolve / unreachable:`)}`);
        for (const [host, reason] of [..._deadDomains].sort((a, b) => a[0].localeCompare(b[0]))) {
          console.log(`  ${host}\t${reason}`);
        }
      } else {
        console.log(`\n${messageColors.success('Dead domains: none detected')}`);
      }
    }
    if (ignoreCache && forceDebug) {
      console.log(messageColors.info('Cache:') + ` Smart caching was disabled`);
    }
    // DNS cache statistics
    const dnsStats = getDnsCacheStats();
    if (dnsStats.digHits + dnsStats.digMisses > 0 || dnsStats.whoisHits + dnsStats.whoisMisses > 0
        || dnsStats.digIgnored > 0) {
      const parts = [];
      if (dnsStats.digHits + dnsStats.digMisses > 0) {
        parts.push(`${messageColors.success(dnsStats.digHits)} dig cached, ${messageColors.timing(dnsStats.digMisses)} fresh`);
      }
      if (dnsStats.whoisHits + dnsStats.whoisMisses > 0) {
        parts.push(`${messageColors.success(dnsStats.whoisHits)} whois cached, ${messageColors.timing(dnsStats.whoisMisses)} fresh`);
      }
      // DOMAINS, not lookups, and worded that way: a skipped domain can stand
      // for more than one dig (the root plus the subdomain fallback it would
      // have reached), so measured against the same scan without the list,
      // `1 dig skipped` sat next to `2 fresh` and invited the wrong
      // subtraction. In the outer condition too, so a run where EVERY dig was
      // skipped still reports instead of printing nothing at all.
      if (dnsStats.digIgnored > 0) {
        parts.push(`${messageColors.highlight(dnsStats.digIgnored)} domain(s) skipped (.dnsignore)`);
      }
      console.log(messageColors.info('DNS cache:') + ` ${parts.join(' | ')}`);
      if (dnsStats.freshDig.length > 0) {
        console.log(messageColors.info('  Fresh dig:') + ` ${dnsStats.freshDig.join(', ')}`);
      }
      if (dnsStats.freshWhois.length > 0) {
        console.log(messageColors.info('  Fresh whois:') + ` ${dnsStats.freshWhois.join(', ')}`);
      }
    }
    // Cloudflare outcome summary. lib/cloudflare.js tallies these on EVERY url
    // regardless of debug mode, explicitly so this can be printed without
    // threading per-URL results back through the orchestration layer -- but
    // nothing ever called getAggregateStats(), so the numbers were collected
    // and discarded. Printed at info level (not --debug) for the same reason
    // the dig-failure report below is: a run where challenges were hit, or
    // where some timed out, is something you want to see by default. Quiet when
    // no URL met Cloudflare, matching that report's print-only-when-non-zero
    // convention. reset:true so a long-lived process starts clean next scan.
    if (!silentMode) {
      try {
        const cf = getCloudflareAggregateStats({ reset: true });
        const outcomes = (cf && cf.byOutcome) || {};
        // `total` counts every URL that went THROUGH Cloudflare handling, not
        // every URL that met a challenge -- a plain page still lands here with
        // outcome 'no_indicators'. Reporting total as "challenged" printed
        // "1 URL(s) challenged" for a page with no Cloudflare at all. Subtract
        // the outcomes that mean "nothing to do" so the line stays quiet on a
        // clean run, and label from the module's own outcome keys rather than
        // inventing names that can drift from buildOutcomeString().
        const quiet = (outcomes['no_indicators'] || 0) + (outcomes['skipped(non-http)'] || 0);
        // 'detection_failed' means the page evaluation never completed, so
        // whether that URL met Cloudflare is exactly what is not known -- it
        // must not be counted as one that did. (It used to land in
        // 'no_indicators' and so sat inside `quiet`; lib/cloudflare.js now
        // labels it honestly, which would otherwise have made a scan of
        // Cloudflare-free pages announce "1 of 1 URL(s) met Cloudflare" off a
        // single flaky evaluation.) It still gets its own line, because a
        // domain that was never bypass-checked is worth knowing about.
        const detectionFailed = outcomes['detection_failed'] || 0;
        const notable = (cf ? cf.total : 0) - quiet - detectionFailed;
        if (notable > 0) {
          const detail = Object.entries(outcomes)
            .filter(([k]) => k !== 'no_indicators' && k !== 'skipped(non-http)' && k !== 'detection_failed')
            .sort((a, b) => b[1] - a[1])
            .map(([k, n]) => `${k} ${n}`)
            .join(', ');
          console.log(messageColors.info(`Cloudflare: ${notable} of ${cf.total} URL(s) met Cloudflare`) +
            (detail ? ` — ${detail}` : '') +
            ` (handling avg ${cf.avgDurationMs}ms, max ${cf.maxDurationMs}ms)`);
        }
        if (detectionFailed > 0) {
          console.log(messageColors.info(`Cloudflare: detection did not complete on ${detectionFailed} URL(s)`) +
            ' — those pages were not bypass-checked; set cloudflare_bypass/cloudflare_phish to attempt handling anyway');
        }
      } catch (cfStatsErr) {
        if (forceDebug) console.log(formatLogMessage('debug', `Cloudflare stats summary failed: ${cfStatsErr.message}`));
      }
    }

    // Surface flaky-resolver damage: dig lookups that failed every attempt
    // (UDP failover + TCP fallback). These are dig-gated matches that may have
    // been missed this run purely because the resolver dropped the query — not
    // dead hosts. Warn-level so it's visible without --debug; a non-zero count
    // is the signal to add a local caching resolver / raise --dig-max-concurrent
    // pacing. Failures aren't cached, so a re-run retries them.
    if (dnsStats.digFailures > 0) {
      console.warn(formatLogMessage('warn', `${dnsStats.digFailures} dig lookup(s) exhausted UDP+TCP without an answer — not cached, a re-run retries them`));
      if (dnsStats.digFailedSamples && dnsStats.digFailedSamples.length > 0) {
        console.warn(messageColors.warn('  Failed dig:') + ` ${dnsStats.digFailedSamples.join(', ')}`);
        // Legend so the reason codes are actionable: SERVFAIL/REFUSED point at
        // the domain (dead/broken NS — no capture lost, retries won't help),
        // timeout points at the link (worth --dig-retry-failed / a caching resolver).
        console.warn(messageColors.warn('  ') + `SERVFAIL/REFUSED = likely dead domain (no capture lost); timeout = flaky link (worth --dig-retry-failed)`);
      }
    }
    // --dnsignore-auto: append newly-detected dead (SERVFAIL/REFUSED) domains to
    // .dnsignore so they're skipped next run. Deduped; timeouts never added.
    if (dnsIgnoreAuto) {
      const r = appendDnsIgnore();
      if (r.added > 0 && !silentMode) {
        console.log(formatLogMessage('info', `[dnsignore] Auto-added ${r.added} dead domain(s) to .dnsignore: ${r.domains.join(', ')}`));
      } else if (r.error && !silentMode) {
        console.warn(formatLogMessage('warn', `[dnsignore] Auto-add failed: ${r.error}`));
      }
    }
  }
  
  // SOCKS5 auth-relay summary. lib/socks-relay.js counts every failed upstream
  // tunnel open per relay, explicitly so this can be reported without a
  // forceDebug re-run -- but nothing ever called getRelayStats(), so those
  // counts were collected and discarded, the same way the Cloudflare outcome
  // tallies were until the summary above started printing them. Read BEFORE
  // closeAllSocksRelays(), which clears the relay map. Warn level and NOT
  // gated on --silent, matching the dig-failure report: a failed tunnel open
  // is a request that never left the machine, which a quiet run still needs.
  // activeConnections is deliberately not reported -- by this point Chromium
  // is gone, so the only field that still means anything is the error count,
  // and closeAllSocksRelays already logs sockets it had to drain under --debug.
  try {
    const relayStats = getSocksRelayStats();
    // Two causes, reported apart because they point at opposite ends of the
    // connection and want opposite fixes. A dial failure means the upstream
    // refused or dropped us; a queue timeout means our own proxy_max_tunnels
    // cap was the binding constraint and the upstream was never asked. Pooled,
    // a run whose failures were 107-to-1 local still advised checking the
    // provider's quota and credentials, i.e. the wrong end of the connection.
    const failedRelays = relayStats.filter(r => r.errors > 0);
    const queuedRelays = relayStats.filter(r => r.queueTimeouts > 0);
    const relayErrors = failedRelays.reduce((n, r) => n + r.errors, 0);
    const relayQueued = queuedRelays.reduce((n, r) => n + r.queueTimeouts, 0);
    if (relayErrors > 0) {
      console.warn(formatLogMessage('warn', `${relayErrors} SOCKS5 upstream tunnel open(s) failed across ${failedRelays.length} of ${relayStats.length} relay(s) — the upstream refused or dropped them`));
      for (const r of failedRelays) {
        console.warn(messageColors.warn('  Relay:') + ` ${r.key} via 127.0.0.1:${r.port} — ${r.errors} failed`);
      }
      console.warn(messageColors.warn('  ') + `check the upstream's concurrent-tunnel quota and its credentials; --debug names each failure's destination`);
    }
    if (relayQueued > 0) {
      console.warn(formatLogMessage('warn', `${relayQueued} SOCKS5 tunnel open(s) gave up waiting for a proxy_max_tunnels slot across ${queuedRelays.length} of ${relayStats.length} relay(s) — the local cap, not the upstream`));
      for (const r of queuedRelays) {
        console.warn(messageColors.warn('  Relay:') + ` ${r.key} via 127.0.0.1:${r.port} — ${r.queueTimeouts} timed out at a cap of ${r.maxTunnels || '?'}`);
      }
      console.warn(messageColors.warn('  ') + `raise proxy_max_tunnels toward what the provider actually grants, or lower this site's concurrency or delay so slots free sooner`);
    }
    if (relayErrors === 0 && relayQueued === 0 && forceDebug && relayStats.length > 0) {
      console.log(formatLogMessage('debug', `${relayStats.length} SOCKS5 auth relay(s), 0 failed upstream tunnel opens`));
    }
  } catch (relayStatsErr) {
    if (forceDebug) console.log(formatLogMessage('debug', `SOCKS5 relay stats summary failed: ${relayStatsErr.message}`));
  }

  // Run the same cleanup the SIGINT/SIGTERM emergency handler does, so normal
  // scan completion isn't left depending on process.exit(0) to override
  // lingering setInterval handles (the cloudflare detection cache schedules
  // one that's otherwise only stopped on signal-driven shutdown).
  try { cleanupCloudflareCache(); } catch (_) {}
  try { wgDisconnectAll(forceDebug); } catch (_) {}
  try { ovpnDisconnectAll(forceDebug); } catch (_) {}
  try { await closeAllSocksRelays(forceDebug); } catch (_) {}

  // Clean process termination
  if (forceDebug) console.log(formatLogMessage('debug', `About to exit process...`));
  process.exit(0);

})();
