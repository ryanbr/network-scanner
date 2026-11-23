const fs = require('fs');
const path = require('path');
const net = require('net');
const { loadComparisonRules, filterUniqueRules } = require('./compare');
const { messageColors, formatLogMessage } = require('./colorize');
const OUTPUT_FILTER_TAG = messageColors.processing('[output-filter]');

// Cache for compiled wildcard regex patterns in matchesIgnoreDomain (capped to prevent memory leak)
const wildcardRegexCache = new Map();
const WILDCARD_CACHE_MAX = 500;

// Per-list index for matchesIgnoreDomain, keyed on the pattern ARRAY itself so
// it is built once per list rather than once per call -- a WeakMap, so a list
// that goes out of scope takes its index with it.
const ignoreIndexCache = new WeakMap();

// Hoisted resource type map — avoid recreating per call
const RESOURCE_TYPE_TO_ADBLOCK = {
  'script': 'script', 'xhr': 'xmlhttprequest', 'fetch': 'xmlhttprequest',
  'stylesheet': 'stylesheet', 'image': 'image', 'font': 'font',
  'document': 'document', 'subdocument': 'subdocument', 'iframe': 'subdocument',
  'websocket': 'websocket', 'media': 'media', 'ping': 'ping', 'other': null
};

/**
 * Does ONE pattern match this domain? The original matcher, logic unchanged.
 *
 * Split out so the plain-host fast path in matchesIgnoreDomain() and the
 * wildcard slow path cannot drift: the slow path runs exactly this function,
 * rather than a second copy of these branches.
 *
 * @param {string} domain - Domain to check
 * @param {string} pattern - One ignore pattern
 * @returns {boolean} True if this pattern matches
 */
function matchesOneIgnorePattern(domain, pattern) {
  if (pattern.includes('*')) {
    // Enhanced wildcard pattern handling
    if (pattern.startsWith('*.')) {
      // Pattern: *.example.com — match exact or any subdomain
      const suffix = pattern.substring(2);
      return domain === suffix || domain.endsWith('.' + suffix);
    } else if (pattern.endsWith('.*')) {
      // Pattern: example.*
      const baseDomain = pattern.slice(0, -2); // Remove ".*"
      return domain.startsWith(baseDomain + '.');
    } else {
      // Complex wildcard pattern (cached). Escape every regex meta-char
      // EXCEPT '*' first, then expand '*' to '.*'. The old code only
      // escaped '.', so a pattern containing '+', '(', '[', '?', etc.
      // would either misbehave (e.g. 'foo+bar.com' would treat '+' as a
      // quantifier) or throw synchronously (unmatched '(' / '[') and the
      // exception would propagate out of .some(). Domain names can't
      // legally contain those chars, but a typo in a user's ignore list
      // would crash the output stage.
      if (!wildcardRegexCache.has(pattern)) {
        if (wildcardRegexCache.size >= WILDCARD_CACHE_MAX) {
          wildcardRegexCache.delete(wildcardRegexCache.keys().next().value);
        }
        const regexPattern = pattern
          .replace(/[.+?^${}()|[\]\\]/g, '\\$&')  // Escape all regex meta-chars except '*'
          .replace(/\*/g, '.*');                  // Now expand '*' to '.*'
        try {
          wildcardRegexCache.set(pattern, new RegExp(`^${regexPattern}$`));
        } catch (_) {
          // Defensive: a still-malformed regex (shouldn't happen after the
          // escape above) becomes a never-match instead of a crash.
          wildcardRegexCache.set(pattern, /(?!)/);
        }
      }
      return wildcardRegexCache.get(pattern).test(domain);
    }
  } else {
    // Exact pattern matching
    return domain === pattern || domain.endsWith('.' + pattern);
  }
}

/**
 * Split a pattern list into the plain host patterns (a Set, answerable by
 * walking the domain's parents) and everything else (wildcards and anything
 * that is not a non-empty string, which stay on the per-pattern path).
 *
 * `len` is kept so a list that grew or shrank since it was indexed is noticed.
 * No caller mutates one today -- every list here comes from a config read once
 * at startup, and nothing in the repo pushes onto an ignore/blocked array --
 * but an index keyed on object identity would otherwise go stale in silence,
 * which is the expensive kind of wrong.
 *
 * @param {Array} patterns - Ignore patterns as configured
 * @returns {{exact: Set<string>, rest: Array, len: number}} Index for the list
 */
function indexIgnorePatterns(patterns) {
  const exact = new Set();
  const rest = [];
  for (const pattern of patterns) {
    // A plain pattern means `domain === p || domain.endsWith('.' + p)`, which
    // is exactly "p is the domain or one of its parents" -- so it can be
    // answered from a Set. An EMPTY pattern cannot: it means
    // `domain.endsWith('.')`, which the parent walk never produces (the walk
    // stops before the empty remainder), so '' stays on the per-pattern path
    // where its original meaning is preserved.
    if (typeof pattern === 'string' && pattern.length > 0 && !pattern.includes('*')) {
      exact.add(pattern);
    } else {
      rest.push(pattern);
    }
  }
  return { exact, rest, len: patterns.length };
}

/**
 * Check if domain matches any ignore patterns (supports wildcards)
 *
 * The plain patterns are answered by walking the domain's own parents against a
 * Set, not by scanning the list. The scan was not merely linear in the list --
 * it built `'.' + pattern` for every (domain, pattern) PAIR, so a 339-entry
 * ignoreDomains over a 3000-request capture meant a million throwaway strings.
 * Measured on that shape: 25.4ms scanning, 3.9ms with the needles precomputed,
 * 0.20ms walking parents. The live scan already matched this way (its own Set
 * plus parent walk in nwss.js); this closes the gap for every other caller,
 * the --har path above all, which asks the question once per request twice over
 * (ignoreDomains and blocked).
 *
 * Wildcards keep the per-pattern path, since a wildcard is not answerable from
 * a Set of hosts -- and that path is matchesOneIgnorePattern(), so the two
 * cannot disagree about a pattern they both accept.
 *
 * TWO deliberate differences from the pre-index version, both of them cases
 * where the old form threw and this one answers. Each is pinned in
 * scripts/test-ignore-matcher.js so it stays a decision rather than a surprise.
 *
 *  1. A non-string `domain` used to throw TypeError from `domain.endsWith` once
 *     it reached a plain pattern, and now returns false against a list of plain
 *     patterns. False is the answer every caller wants -- all of them read true
 *     as "drop this domain".
 *  2. A malformed list ENTRY (a non-string, which `pattern.includes` throws on)
 *     no longer makes the verdict depend on its POSITION. `[42, 'example.com']`
 *     threw for 'example.com' while `['example.com', 42]` returned true, because
 *     `.some()` evaluated in order and short-circuited; the Set is consulted
 *     first, so both now return true. A list where nothing matches still throws,
 *     which is the loud case and is left alone.
 *
 * Both follow this module's existing rule that a typo in a user's ignore list
 * must not crash the output stage -- what the wildcard catch below exists for.
 *
 * @param {string} domain - Domain to check
 * @param {string[]} ignorePatterns - Array of ignore patterns
 * @returns {boolean} True if domain should be ignored
 */
function matchesIgnoreDomain(domain, ignorePatterns) {
  if (!ignorePatterns || !Array.isArray(ignorePatterns) || ignorePatterns.length === 0) {
    return false;
  }

  let index = ignoreIndexCache.get(ignorePatterns);
  if (!index || index.len !== ignorePatterns.length) {
    index = indexIgnorePatterns(ignorePatterns);
    ignoreIndexCache.set(ignorePatterns, index);
  }

  if (index.exact.size > 0 && typeof domain === 'string') {
    // The domain, then each of its parents: 'a.b.example.com' asks a.b.example.com,
    // b.example.com, example.com, com. That is every string the plain-pattern
    // test could have matched, and no others.
    let current = domain;
    while (current) {
      if (index.exact.has(current)) return true;
      const dot = current.indexOf('.');
      if (dot < 0) break;
      current = current.slice(dot + 1);
    }
  }

  return index.rest.length > 0 &&
    index.rest.some(pattern => matchesOneIgnorePattern(domain, pattern));
}

/**
 * Extract domain from a formatted rule back to plain domain
 * @param {string} rule - Formatted rule (e.g., "||domain.com^", "127.0.0.1 domain.com", etc.)
 * @returns {string|null} Plain domain or null if cannot extract
 */
function extractDomainFromRule(rule) {
  if (!rule || rule.startsWith('!')) {
    return null; // Skip comments
  }
  
  // Handle different output formats
  if (rule.startsWith('||')) {
    // Adblock format: ||domain.com^ , ||domain.com^$script, and the PATH form
    // ||domain.com/path/ that output_regex produces -- which carries no '^',
    // so an `includes('^')` guard sent it to the plain-domain fallback and
    // returned the whole rule. The only consumer is the ignoreDomains filter
    // in handleOutput, which then compared '||domain.com/path/' against the
    // ignore list and kept the rule. Split on either terminator.
    return rule.substring(2).split(/[\^/]/)[0];
  } else if (rule.match(/^(127\.0\.0\.1|0\.0\.0\.0)\s+/)) {
    // Localhost format: 127.0.0.1 domain.com or 0.0.0.0 domain.com
    return rule.split(/\s+/)[1];
  } else if (rule.startsWith('local=/') && rule.endsWith('/')) {
    // DNSmasq format: local=/domain.com/
    // 'local=/' is SEVEN characters; substring(6) started on the slash and
    // returned '/domain.com', which matchesIgnoreDomain can never match --
    // so --dnsmasq output silently escaped ignoreDomains, the same way
    // unbound did before 4.1.1 fixed the post-processing copy.
    return rule.substring(7, rule.length - 1);
  } else if (rule.startsWith('server=/') && rule.endsWith('/')) {
    // DNSmasq old format: server=/domain.com/ -- 'server=/' is EIGHT
    // characters; same off-by-one as local=/ above.
    return rule.substring(8, rule.length - 1);
  } else if (rule.startsWith('local-zone: "') && rule.includes('" always_null')) {
    // Unbound format: local-zone: "domain.com." always_null
    const domain = rule.substring(13).split('"')[0];
    return domain.endsWith('.') ? domain.slice(0, -1) : domain;
  } else if (rule.startsWith('{ +block } .')) {
    // Privoxy format: { +block } .domain.com
    return rule.substring(12);
  } else if (rule.match(/^\(\^\|\\\.\)/)) {
    // Pi-hole regex format: (^|\.)domain\.com$
    return rule.replace(/^\(\^\|\\?\.\)/, '').replace(/\\\./g, '.').replace(/\$$/, '');
  }
  
  // If no format matches, assume it's already a plain domain
  return rule.includes('.') ? rule : null;
}

/**
 * Whether a matched key can be emitted as a rule.
 *
 * This replaced a flat `domain.length <= 6` test, which silently dropped real
 * domains from EVERY output format: bit.ly, goo.gl, vk.com, qq.com, adf.ly,
 * t.co, x.com, ok.ru and is.gd all produced no rule at all, with no warning,
 * because each caller just skips a null. The length was also measured on the
 * whole key including any path, so `t.co/ads/` (9 chars) sailed through while
 * the bare host did not — proof the number wasn't protecting anything
 * structural. What the guard is actually for is junk from `output_regex`
 * captures, so the checks are structural instead: a dot, no empty labels, a
 * two-character-minimum TLD, and at least `x.yy`. IP literals are accepted
 * explicitly, since a request to a bare address is a legitimate rule and a
 * numeric last label would otherwise fail the TLD check.
 *
 * @param {string} host - Host portion of the matched key (no path)
 * @returns {string|null} null if emittable, else a short reason for debug logs
 * @private
 */
// A DNS label: letters, digits, hyphen and underscore (real hosts use it),
// never leading or trailing hyphen. Anything else is either impossible in DNS
// or meaningful to the filter syntax.
const HOST_LABEL = /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/i;

function hostRejectionReason(host) {
  if (!host) return 'empty host';
  // IPv4 only. A bare IPv6 host would fail the TLD check below, but it is also
  // wrong in most output formats (`local=/::1/`, `0.0.0.0 ::1`), and it cannot
  // reach here from a scan anyway: URL parsing keeps the brackets, and
  // '[2001:db8::1]' has no dot so it is refused exactly as it was before.
  if (net.isIP(host) === 4) return null; // bare IPv4 rules are legitimate
  if (!host.includes('.')) return 'no dot';
  const labels = host.split('.');
  for (let i = 0; i < labels.length; i++) {
    if (labels[i].length === 0) return 'empty label';
  }
  if (labels[labels.length - 1].length < 2) return 'single-character TLD';
  if (host.length < 4) return `shorter than 4 characters (${host.length})`;
  // CHARACTER SET. Structure alone is not enough: a hostname reaches here from
  // whatever a page asked the browser to fetch, and several characters that
  // survive URL parsing are filter SYNTAX. Measured, before this check:
  //   https://*.com/x.js        -> ||*.com^        blocks every .com domain
  //   https://a$b.com/x.js      -> ||a$b.com^      '$' begins rule options
  //   https://ads.com$all/x.js  -> ||ads.com$all^  '$all' is a real option
  // A page can put any of these in a url it fetches, so this needs no access to
  // the machine. DNS allows only letters, digits and hyphen (underscore in
  // practice), and punycode is already ASCII here, so an allowlist costs
  // nothing legitimate.
  if (host.length > 253) return `longer than 253 characters (${host.length})`;
  for (let i = 0; i < labels.length; i++) {
    if (labels[i].length > 63) return `label longer than 63 characters (${labels[i].length})`;
    if (!HOST_LABEL.test(labels[i])) return `invalid character in label "${labels[i].slice(0, 32)}"`;
  }
  return null;
}

/**
 * Formats a domain according to the specified output mode
 * @param {string} domain - The domain to format
 * @param {object} options - Formatting options
 * @param {string|null} options.localhostIP - Use custom IP format (e.g., '127.0.0.1', '0.0.0.0') 
 * @param {boolean} options.plain - Use plain domain format (no adblock syntax)
 * @param {boolean} options.adblockRules - Generate adblock filter rules with resource types
 * @param {boolean} options.dnsmasq - Use dnsmasq local format
 * @param {boolean} options.dnsmasqOld - Use dnsmasq old server format
 * @param {boolean} options.unbound - Use unbound local-zone format
 * @param {boolean} options.privoxy - Use Privoxy block format
 * @param {boolean} options.pihole - Use Pi-hole regex format
 * @param {string} options.resourceType - Resource type for adblock rules (script, xhr, iframe, css, image, etc.)
 * @returns {string} The formatted domain
 */
function formatDomain(domain, options = {}) {
  const { localhostIP = null, plain = false, adblockRules = false, dnsmasq = false, dnsmasqOld = false, unbound = false, privoxy = false, pihole = false, resourceType = null, forceDebug = false } = options;

  if (!domain) return null;

  // Path-prefix rules (from output_regex) are stored as "host/path/" — they
  // contain a '/'. Only adblock can express a path; every domain-only format
  // (dnsmasq/unbound/pihole/hosts/privoxy/plain) falls back to the bare host
  // (everything before the first '/') so output stays valid in all formats.
  const slash = domain.indexOf('/');
  const isPathRule = slash !== -1;
  const rawHost = isPathRule ? domain.slice(0, slash) : domain;
  const pathPart = isPathRule ? domain.slice(slash) : '';

  // A single trailing dot is the legal root-anchored form of the same host, and
  // Chrome preserves it: new URL('http://ads.example.com./t.js').hostname is
  // 'ads.example.com.'. No output format wants it (it would emit ||host.^, which
  // matches nothing), and refusing it would silently drop a real domain — the
  // very failure this guard caused before. So normalise one dot and continue;
  // anything further ('host..') still trips the empty-label check below.
  const host = rawHost.length > 1 && rawHost.endsWith('.') ? rawHost.slice(0, -1) : rawHost;

  // Validate the HOST, not the whole key — a path must not be able to pad a
  // malformed host past the check (or vice versa).
  const rejection = hostRejectionReason(host);
  if (rejection) {
    if (forceDebug) {
      console.log(formatLogMessage('debug', `${OUTPUT_FILTER_TAG} Not emitting ${domain}: ${rejection}`));
    }
    return null;
  }

  // If plain is true, always return just the host regardless of other options
  if (plain) {
    return host;
  }

  // Apply specific format based on output mode
  if (pihole) {
    // Escape dots for regex and use Pi-hole format: (^|\.)domain\.com$
    const escapedDomain = host.replace(/\./g, '\\.');
    return `(^|\\.)${escapedDomain}$`;
  } else if (privoxy) {
    return `{ +block } .${host}`;
  } else if (dnsmasq) {
    return `local=/${host}/`;
  } else if (dnsmasqOld) {
    return `server=/${host}/`;
  } else if (unbound) {
    return `local-zone: "${host}." always_null`;
  } else if (localhostIP) {
    return `${localhostIP} ${host}`;
  } else if (adblockRules && resourceType) {
    // Adblock with resource-type modifier. A path rule self-anchors via its
    // trailing '/', so it takes no '^' separator; a domain rule needs '^'.
    //
    // The '$' is what makes the type a MODIFIER. Without it the rule was
    // `||host^script`, where '^' is a separator placeholder and 'script' is
    // literal path text -- so every --adblock-rules rule matched URLs whose
    // PATH began with the type name instead of requests OF that type.
    // Measured before this: validateAdblockRule accepted `||host^script` and
    // reported modifiers: [], i.e. it parsed none. README.md, test-compare.js
    // and test-adblock-parity.js all use the `^$type` form; only
    // test-output-format.js pinned the broken one, and it has been repinned.
    return isPathRule ? `||${host}${pathPart}$${resourceType}` : `||${host}^$${resourceType}`;
  } else {
    // Default adblock: ||host^ for a domain, ||host/path/ for a path rule
    // (the path already anchors, so no trailing '^').
    return isPathRule ? `||${host}${pathPart}` : `||${host}^`;
  }
}

/**
 * Maps Puppeteer resource types to adblock filter modifiers
 * @param {string} resourceType - Puppeteer resource type
 * @returns {string|null} Adblock filter modifier, or null if should be ignored
 */
function mapResourceTypeToAdblockModifier(resourceType) {
  return RESOURCE_TYPE_TO_ADBLOCK[resourceType] || null;
}

/**
 * output_regex: derive a rule key from a matched URL.
 *
 * Capture group 1 (or the whole match) becomes the stored key, so a stable
 * folder on a host that also serves legit content can be blocked as
 * ||host/script/ rather than taking the whole host with ||host^.
 *
 * The capture must be a host+path shape: a '/' with a dotted host before it.
 * That refuses two mis-written patterns which would otherwise emit garbage --
 * one that swallows the scheme (host part reads "https:") and one that captures
 * a path with no host -- and it also refuses a HOST-ONLY capture, which falls
 * back rather than narrowing the host. Callers wanting a bare ||host^ key the
 * normal way (subDomains / rootDomain); output_regex only ever adds a path.
 *
 * Extracted so the live scan and the capture path cannot drift. They had
 * already drifted once on this exact kind of key: "subDomains": true is
 * honoured by matchEntries() here but ignored by nwss.js, which tests
 * `subDomains === 1`. A config key that reads as supported and silently is not
 * is the failure mode worth designing out, not re-discovering.
 *
 * @param {string} matchedUrl - The URL that matched, or null/'' to opt out
 * @param {RegExp|null} outputRegex - Compiled site output_regex, or null
 * @param {string} fallbackKey - The key to use when the regex does not apply
 * @returns {string} The capture when it is a valid host+path, else fallbackKey
 */
function outputKeyFromUrl(matchedUrl, outputRegex, fallbackKey) {
  if (!outputRegex || !matchedUrl) return fallbackKey;
  const m = matchedUrl.match(outputRegex);
  if (!m) return fallbackKey;
  const cap = (m[1] != null ? m[1] : m[0]);
  const sl = cap ? cap.indexOf('/') : -1;
  if (sl > 0 && cap.slice(0, sl).includes('.')) return cap;
  return fallbackKey;
}

/**
 * Formats an array of domains according to site and global settings
 * @param {Set<string>|Map<string, Set<string>>} matchedDomains - Set of matched domains or Map of domain -> resource types
 * @param {object} siteConfig - Site-specific configuration
 * @param {object} globalOptions - Global formatting options
 * @returns {string[]} Array of formatted rules
 */
function formatRules(matchedDomains, siteConfig = {}, globalOptions = {}) {
  const {
    localhostIP = null,
    plainOutput = false,
    adblockRulesMode = false,
    dnsmasqMode = false,
    dnsmasqOldMode = false,
    unboundMode = false,
    privoxyMode = false,
    piholeMode = false
 ,
    forceDebug = false
  } = globalOptions;
  
  // Site-level overrides
  const siteLocalhostIP = siteConfig.localhost || null;
  const sitePlainSetting = siteConfig.plain === true;
  const siteAdblockRules = siteConfig.adblock_rules === true;
  const siteDnsmasq = siteConfig.dnsmasq === true;
  const siteDnsmasqOld = siteConfig.dnsmasq_old === true;
  const siteUnbound = siteConfig.unbound === true;
  const sitePrivoxy = siteConfig.privoxy === true;
  const sitePihole = siteConfig.pihole === true;
  
  // Validate output format compatibility - silently ignore incompatible combinations
  const activeFormats = [
    dnsmasqMode || siteDnsmasq,
    dnsmasqOldMode || siteDnsmasqOld,
    unboundMode || siteUnbound,
    privoxyMode || sitePrivoxy,
    piholeMode || sitePihole,
    adblockRulesMode || siteAdblockRules,
    (localhostIP || siteLocalhostIP) ? true : false,
    plainOutput || sitePlainSetting
  ].filter(Boolean).length;
  
  if (activeFormats > 1) {
    // Multiple formats specified - fall back to standard adblock format
    const formatOptions = {
      localhostIP: null,
      plain: false,
      adblockRules: false,
      dnsmasq: false,
      dnsmasqOld: false,
      unbound: false,
      privoxy: false,
      pihole: false,
      forceDebug
    };
    
    const formattedRules = [];
    const domainsToProcess = matchedDomains instanceof Set ? matchedDomains : new Set(matchedDomains.keys());
    domainsToProcess.forEach(domain => {
      const formatted = formatDomain(domain, formatOptions);
      if (formatted) {
        formattedRules.push(formatted);
      }
    });
    return formattedRules;
  }
  
  // Determine final formatting options
  const formatOptions = {
    localhostIP: siteLocalhostIP || localhostIP,
    plain: plainOutput || sitePlainSetting,
    adblockRules: adblockRulesMode || siteAdblockRules,
    dnsmasq: dnsmasqMode || siteDnsmasq,
    dnsmasqOld: dnsmasqOldMode || siteDnsmasqOld,
    unbound: unboundMode || siteUnbound,
    privoxy: privoxyMode || sitePrivoxy,
    pihole: piholeMode || sitePihole,
    forceDebug
  };
  
  const formattedRules = [];
  
  if (matchedDomains instanceof Map && formatOptions.adblockRules) {
    // Handle Map format with resource types for --adblock-rules
    matchedDomains.forEach((resourceTypes, domain) => {
      if (resourceTypes.size > 0) {
        let hasValidResourceType = false;
        
        // Generate one rule per resource type found for this domain
        resourceTypes.forEach(resourceType => {
          const adblockModifier = mapResourceTypeToAdblockModifier(resourceType);
          // Skip if modifier is null (e.g., 'other' type)
          if (adblockModifier) {
            hasValidResourceType = true;
            const formatted = formatDomain(domain, {
              ...formatOptions,
              resourceType: adblockModifier
            });
            if (formatted) {
              formattedRules.push(formatted);
            }
          }
        });
        
        // If no valid resource types were found, add a generic rule
        if (!hasValidResourceType) {
          const formatted = formatDomain(domain, formatOptions);
          if (formatted) {
            formattedRules.push(formatted);
          }
        }
      } else {
        // Fallback to generic rule if no resource types
        const formatted = formatDomain(domain, formatOptions);
        if (formatted) {
          formattedRules.push(formatted);
        }
      }
    });
  } else {
    // Handle Set format (legacy behavior) or other modes (including privoxy and pihole)
    const domainsToProcess = matchedDomains instanceof Set ? matchedDomains : new Set(matchedDomains.keys());
    domainsToProcess.forEach(domain => {
      const formatted = formatDomain(domain, formatOptions);
      if (formatted) {
        formattedRules.push(formatted);
      }
    });
  }
  
  return formattedRules;
}

/**
 * Removes duplicate rules while preserving comments (lines starting with !)
 * @param {string[]} lines - Array of output lines
 * @returns {string[]} Array with duplicates removed
 */
function removeDuplicates(lines) {
  const uniqueLines = [];
  const seenRules = new Set();
  
  for (const line of lines) {
    if (line.startsWith('!') || !seenRules.has(line)) {
      uniqueLines.push(line);
      if (!line.startsWith('!')) {
        seenRules.add(line);
      }
    }
  }
  
  return uniqueLines;
}

/**
 * Builds the final output lines from processing results
 * @param {Array} results - Array of processing results from processUrl
 * @param {object} options - Output options
 * @param {boolean} options.showTitles - Include URL titles in output
 * @param {boolean} options.removeDupes - Remove duplicate rules
 * @param {string[]} options.ignoreDomains - Domains to filter out from final output
 * @param {boolean} options.forLogFile - Include titles regardless of showTitles (for log files)
 * @returns {object} Object containing outputLines and outputLinesWithTitles
 */
function buildOutputLines(results, options = {}) {
  const { showTitles = false, removeDupes = false, ignoreDomains = [], forLogFile = false } = options;
  
  // Consolidate rules from all results, handling multiple results for same URL
  const consolidatedRules = new Map(); // URL -> { rules: Set, originalUrl, regexes: Set }
  let successfulPageLoads = 0;

  results.forEach(result => {
    if (result) {
      if (result.success) {
        successfulPageLoads++;
      }
      if (result.rules && result.rules.length > 0) {
        if (!consolidatedRules.has(result.url)) {
          consolidatedRules.set(result.url, { rules: new Set(), originalUrl: result.originalUrl || result.url, regexes: new Set() });
        }
        const entry = consolidatedRules.get(result.url);
        result.rules.forEach(rule => entry.rules.add(rule));
        if (Array.isArray(result.matchedRegexes)) {
          result.matchedRegexes.forEach(rx => entry.regexes.add(rx));
        }
        // Prefer the original URL from any result entry that has one different from final
        if (result.originalUrl && result.originalUrl !== result.url) {
          entry.originalUrl = result.originalUrl;
        }
      }
    }
  });

  // Convert consolidated rules back to array format
  const finalSiteRules = [];
  consolidatedRules.forEach((entry, url) => {
    if (entry.rules.size > 0) {
      finalSiteRules.push({
        url: url,
        originalUrl: entry.originalUrl,
        regexes: Array.from(entry.regexes),
        rules: Array.from(entry.rules)
      });
    }
  });
  
  // Build output lines
  const outputLines = [];
  const outputLinesWithTitles = [];
  let filteredOutCount = 0;
  
  for (const { url, originalUrl, regexes, rules } of finalSiteRules) {
    if (rules.length > 0) {
      // Build title comments — include redirect source if URL changed and matched regex(es)
      const titleLines = [`! ${url}`];
      if (originalUrl && originalUrl !== url) {
        titleLines.push(`! Redirected from: ${originalUrl}`);
      }
      if (regexes && regexes.length > 0) {
        titleLines.push(`! Regex: ${regexes.join(', ')}`);
      }

      // Regular output (for -o files and console) - only add titles if --titles flag used
      if (showTitles) {
        outputLines.push(...titleLines);
      }

      // Filter out ignored domains from rules
      const filteredRules = rules.filter(rule => {
        const domain = extractDomainFromRule(rule);
        if (domain && matchesIgnoreDomain(domain, ignoreDomains)) {
          filteredOutCount++;
          if (options.forceDebug) {
            console.log(formatLogMessage('debug', `${OUTPUT_FILTER_TAG} Removed rule matching ignoreDomains: ${rule} (domain: ${domain})`));
          } else if (!options.silentMode) {
            console.log(formatLogMessage('info', `Filtered out: ${domain}`));
          }
          return false;
        }
        return true;
      });

      outputLines.push(...filteredRules);

      // Output with titles (for auto-saved log files) - always add titles
      outputLinesWithTitles.push(...titleLines);
      outputLinesWithTitles.push(...filteredRules);
    }
  }
  
  // Log filtered domains if any were removed
  if (filteredOutCount > 0) {
    if (options.forceDebug) {
      console.log(formatLogMessage('debug', `${OUTPUT_FILTER_TAG} Total: ${filteredOutCount} rules filtered out matching ignoreDomains patterns`));
    } else if (!options.silentMode) {
      console.log(formatLogMessage('info', `${filteredOutCount} domains filtered out by ignoreDomains`));
    }
  }
  
  // Remove duplicates if requested
  const finalOutputLines = removeDupes ? removeDuplicates(outputLines) : outputLines;
  
  return {
    outputLines: finalOutputLines,
    outputLinesWithTitles,
    successfulPageLoads,
    totalRules: finalOutputLines.filter(line => !line.startsWith('!')).length,
    filteredOutCount
  };
}

/**
 * Writes output to file or console
 * @param {string[]} lines - Lines to output
 * @param {string|null} outputFile - File path to write to, or null for console output
 * @param {boolean} silentMode - Suppress console messages
 * @returns {boolean} Success status
 */
function writeOutput(lines, outputFile = null, silentMode = false) {
  try {
    if (outputFile) {
      // Ensure output directory exists
      const outputDir = path.dirname(outputFile);
      if (outputDir !== '.') {
        fs.mkdirSync(outputDir, { recursive: true });
      }
      
      fs.writeFileSync(outputFile, lines.join('\n') + '\n');
      if (!silentMode) {
        console.log(`\n${messageColors.success('Rules saved to')} ${outputFile}`);
      }
    } else {
      // Console output
      if (lines.length > 0 && !silentMode) {
        console.log(`\n${messageColors.highlight('--- Generated Rules ---')}`);
      }
      console.log(lines.join('\n'));
    }
    return true;
  } catch (error) {
    console.error(`Failed to write output: ${error.message}`);
    return false;
  }
}

/**
 * Main output handler that combines all output operations
 * @param {Array} results - Processing results from scanner
 * @param {object} config - Output configuration
 * @returns {object} Output statistics and file paths
 */
function handleOutput(results, config = {}) {
  const {
    outputFile = null,
    compareFile = null,
    appendMode = false,
    showTitles = false,
    removeDupes = false,
    silentMode = false,
    dumpUrls = false,
    adblockRulesLogFile = null,
    forceDebug = false,
    ignoreDomains = []
  } = config;
  
  // Handle append mode
  if (outputFile && appendMode) {
    try {
      // Build output lines first. buildOutputLines already applies
      // removeDuplicates internally when removeDupes is true, so we don't
      // need a second pass here.
      const {
        outputLines,
        outputLinesWithTitles,
        successfulPageLoads,
        totalRules,
        filteredOutCount
      } = buildOutputLines(results, { showTitles, removeDupes, ignoreDomains, forceDebug });
      const deduplicatedOutputLines = outputLines;
      
      // Read existing file content via a single open() instead of stat+open
      // (and avoid TOCTOU between an existsSync check and the read).
      let existingContent = '';
      try {
        existingContent = fs.readFileSync(outputFile, 'utf8');
      } catch (readErr) {
        if (readErr.code !== 'ENOENT') throw readErr;
        // File doesn't exist - append mode should create it
        if (forceDebug) console.log(formatLogMessage('debug', `Append mode: Creating new file ${outputFile}`));
      }

      // Parse existing rules for comparison (exclude comments). Hoist the
      // single .trim() into a local so we don't walk the file content twice.
      const existingRules = new Set();
      const trimmedExisting = existingContent.trim();
      if (trimmedExisting) {
        const lines = trimmedExisting.split('\n');
        lines.forEach(line => {
          const cleanLine = line.trim();
          if (cleanLine && !cleanLine.startsWith('!') && !cleanLine.startsWith('#')) {
            existingRules.add(cleanLine);
          }
        });
      }
      
      // Filter out rules that already exist (exclude comments from filtering)
      const newRules = deduplicatedOutputLines.filter(rule => {
        return rule.startsWith('!') || !existingRules.has(rule);
      });
      
      // Count non-comment rules once and reuse below (was three throwaway
      // filter-array allocations: success log, else-branch log, return obj).
      let newRuleCount = 0;
      for (let i = 0; i < newRules.length; i++) {
        if (!newRules[i].startsWith('!')) newRuleCount++;
      }

      if (newRules.length > 0) {
        // Prepare content to append
        let appendContent = '';

        // Ensure there's a newline before appending if file has content
        if (existingContent && !existingContent.endsWith('\n')) {
          appendContent = '\n';
        }

        // Add new rules
        appendContent += newRules.join('\n') + '\n';

        // Append to file
        fs.appendFileSync(outputFile, appendContent);

        if (!silentMode) {
          console.log(`${messageColors.success('Appended')} ${newRuleCount} new rules to: ${outputFile} (${existingRules.size} rules already existed${removeDupes ? ', duplicates removed' : ''})`);
        }
      } else if (!silentMode) {
        // No new rules — report the dedup'd input count instead. Same loop
        // pattern as above to avoid filter().length allocating an array.
        let ruleCount = 0;
        for (let i = 0; i < deduplicatedOutputLines.length; i++) {
          if (!deduplicatedOutputLines[i].startsWith('!')) ruleCount++;
        }
        console.log(`${messageColors.info('No new rules')} to append - all ${ruleCount} rules already exist in: ${outputFile}`);
      }

      // Write log file output if --dumpurls is enabled
      let logSuccess = true;
      if (dumpUrls && adblockRulesLogFile) {
        logSuccess = writeOutput(outputLinesWithTitles, adblockRulesLogFile, silentMode);
      }

      return {
        success: logSuccess,
        outputFile,
        adblockRulesLogFile,
        successfulPageLoads,
        totalRules: newRuleCount,
        filteredOutCount,
        totalLines: newRules.length,
        outputLines: null,
        appendedRules: newRuleCount,
        existingRules: existingRules.size
      };
      
    } catch (appendErr) {
      console.error(`Failed to append to ${outputFile}: ${appendErr.message}`);
      return { success: false };
    }
  }

  // Build output lines
  const {
    outputLines,
    outputLinesWithTitles,
    successfulPageLoads,
    totalRules,
    filteredOutCount
  } = buildOutputLines(results, { showTitles, removeDupes, ignoreDomains, forceDebug });
  
  // Apply comparison filtering if compareFile is specified
  let filteredOutputLines = outputLines;
  if (compareFile && outputLines.length > 0) {
    try {
      const comparisonRules = loadComparisonRules(compareFile, forceDebug);
      // Count non-comment lines once each side instead of building filter
      // arrays just to read .length (was three allocations per log line).
      let originalCount = 0;
      for (let i = 0; i < outputLines.length; i++) {
        if (!outputLines[i].startsWith('!')) originalCount++;
      }
      filteredOutputLines = filterUniqueRules(outputLines, comparisonRules, forceDebug);

      if (!silentMode) {
        let uniqueCount = 0;
        for (let i = 0; i < filteredOutputLines.length; i++) {
          if (!filteredOutputLines[i].startsWith('!')) uniqueCount++;
        }
        console.log(formatLogMessage('compare', `Filtered ${originalCount - uniqueCount} existing rules, ${uniqueCount} unique rules remaining`));
      }
    } catch (compareError) {
      console.error(messageColors.error('Compare operation failed:') + ` ${compareError.message}`);
      return { success: false, totalRules: 0, successfulPageLoads: 0 };
    }
  }
  
  // Write main output
  const mainSuccess = writeOutput(filteredOutputLines, outputFile, silentMode);
  
  // Write log file output if --dumpurls is enabled
  let logSuccess = true;
  if (dumpUrls && adblockRulesLogFile) {
    logSuccess = writeOutput(outputLinesWithTitles, adblockRulesLogFile, silentMode);
  }

  // Count non-comment lines once (used by totalRules below). Doing this with a
  // single loop avoids the .filter().length pattern that allocates a throwaway
  // array.
  let finalRuleCount = 0;
  for (let i = 0; i < filteredOutputLines.length; i++) {
    if (!filteredOutputLines[i].startsWith('!')) finalRuleCount++;
  }

  return {
    success: mainSuccess && logSuccess,
    outputFile,
    adblockRulesLogFile,
    successfulPageLoads,
    totalRules: finalRuleCount,
    filteredOutCount,
    totalLines: filteredOutputLines.length,
    outputLines: outputFile ? null : filteredOutputLines // Only return lines if not written to file
  };
}

/**
 * Get output format description for debugging/logging
 * @param {object} options - Format options
 * @returns {string} Human-readable format description
 */
function getFormatDescription(options = {}) {
  const { localhostIP = null, plain = false, adblockRules = false, dnsmasq = false, dnsmasqOld = false, unbound = false, privoxy = false, pihole = false } = options;
  
  // Plain always takes precedence
  if (plain) {
    return 'Plain domains only';
  }
  
  if (pihole) {
    return 'Pi-hole regex format ((^|\\.)domain\\.com$)';
  } else if (privoxy) {
    return 'Privoxy format ({ +block } .domain.com)';
  } else if (dnsmasq) {
    return 'DNSmasq format (local=/domain.com/)';
  } else if (dnsmasqOld) {
    return 'DNSmasq old format (server=/domain.com/)';
  } else if (unbound) {
    return 'Unbound format (local-zone: "domain.com." always_null)';
  } else if (adblockRules) {
    return 'Adblock filter rules with resource type modifiers (||domain.com^$script)';
  } else if (localhostIP) {
    return `Localhost format (${localhostIP} domain.com)`;
  } else {
    return 'Adblock format (||domain.com^)';
  }
}

module.exports = {
  formatDomain,
  formatRules,
  outputKeyFromUrl,
  hostRejectionReason,
  removeDuplicates,
  buildOutputLines,
  writeOutput,
  handleOutput,
  getFormatDescription, 
  mapResourceTypeToAdblockModifier,
  matchesIgnoreDomain,
  extractDomainFromRule
};
