#!/usr/bin/env node
/**
 * What matchesIgnoreDomain() answers, and how fast.
 *
 * This is the gate in front of every rule nwss emits: eleven call sites across
 * nwss.js, the curl/grep/searchstring content paths, nettools, output.js's own
 * final filter and the --har capture path. It had no test file.
 *
 * It was a linear scan of the pattern list that built `'.' + pattern` for every
 * (domain, pattern) PAIR -- so a 339-entry ignoreDomains over a 3000-request
 * capture allocated about a million throwaway strings, 25.4ms where walking the
 * domain's parents against a Set takes 0.20ms. The plain patterns now go
 * through that Set; wildcards keep the per-pattern path.
 *
 * The risk in that change is not speed, it is MEANING: a plain pattern means
 * `domain === p || domain.endsWith('.' + p)`, and a parent walk is only
 * equivalent if nothing else was quietly riding on the old form. So the checks
 * below are DIFFERENTIAL -- the oracle is the pre-index implementation, copied
 * verbatim, and every (domain, pattern) pair must get the same verdict from
 * both. One difference is deliberate and pinned as such.
 *
 * The last check is a performance GATE rather than a measurement: the parity
 * checks pass against the old implementation by construction (it is the
 * oracle), so without a timing floor a revert would leave this suite green.
 */

const { matchesIgnoreDomain } = require('../lib/output.js');

let failures = 0;
let checks = 0;
const check = (name, ok, detail) => {
  checks++;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!ok) failures++;
};

// --- The oracle: matchesIgnoreDomain exactly as it was before the Set index,
//     wildcard regex cache included. Do not "improve" this; its only job is to
//     be the old behaviour.
const oracleWildcardCache = new Map();
function oracle(domain, ignorePatterns) {
  if (!ignorePatterns || !Array.isArray(ignorePatterns) || ignorePatterns.length === 0) {
    return false;
  }
  return ignorePatterns.some(pattern => {
    if (pattern.includes('*')) {
      if (pattern.startsWith('*.')) {
        const suffix = pattern.substring(2);
        return domain === suffix || domain.endsWith('.' + suffix);
      } else if (pattern.endsWith('.*')) {
        const baseDomain = pattern.slice(0, -2);
        return domain.startsWith(baseDomain + '.');
      } else {
        if (!oracleWildcardCache.has(pattern)) {
          const regexPattern = pattern
            .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
            .replace(/\*/g, '.*');
          try {
            oracleWildcardCache.set(pattern, new RegExp(`^${regexPattern}$`));
          } catch (_) {
            oracleWildcardCache.set(pattern, /(?!)/);
          }
        }
        return oracleWildcardCache.get(pattern).test(domain);
      }
    } else {
      return domain === pattern || domain.endsWith('.' + pattern);
    }
  });
}

// --- Corpus. Patterns cover each branch of the matcher and the shapes a
//     config really carries; domains cover the matches, the near-misses that a
//     too-wide matcher would swallow, and the degenerate hosts a page can
//     actually produce.
const PATTERNS = [
  'example.com', 'ads.example.com', 'com', 'co.uk', 'example.co.uk',
  'bit.ly', 'x.com', 'localhost', '192.0.2.1',
  '*.ads.example', '*.example.com', '*.com', '*.',
  'tracker.*', 'example.*', '.*',
  'a*b.com', '*mid*.com', '*', '**', 'foo+bar.com', 'a(b.com', 'a[b.com',
  '', '.', '.leading.com', 'trailing.com.', 'UPPER.example.com',
  'xn--xample-2of.com', 'a'.repeat(70) + '.com'
];
const DOMAINS = [
  'example.com', 'www.example.com', 'a.b.c.example.com', 'notexample.com',
  'example.com.evil.net', 'example.co.uk', 'www.example.co.uk',
  'ads.example', 'deep.ads.example', 'x.ads.example',
  'tracker.co', 'tracker.co.uk', 'tracker', 'amidb.com', 'ab.com', 'axxb.com',
  'foo+bar.com', 'a(b.com', 'bit.ly', 'x.com', 'localhost', '192.0.2.1',
  'example.com.', 'x.example.com.', '.example.com', 'x..example.com',
  'UPPER.example.com', 'upper.example.com', 'xn--xample-2of.com',
  '', '.', '..', 'a', 'a.', 'com', 'co.uk', 'a'.repeat(70) + '.com',
  'sub.' + 'a'.repeat(70) + '.com'
];

// 1. Every pattern on its own, against every domain -- isolates each branch.
let singleDiffs = [];
for (const p of PATTERNS) {
  for (const d of DOMAINS) {
    const got = matchesIgnoreDomain(d, [p]);
    const want = oracle(d, [p]);
    if (got !== want) singleDiffs.push(`[${JSON.stringify(p)}] ${JSON.stringify(d)}: got ${got} want ${want}`);
  }
}
check('single-pattern parity with the pre-index matcher', singleDiffs.length === 0,
  singleDiffs.length ? singleDiffs.slice(0, 4).join(' | ') : `${PATTERNS.length * DOMAINS.length} pairs`);

// 2. Mixed lists, which is what exercises the plain/wildcard SPLIT: a pattern
//    sorted into the wrong bucket is invisible in a one-pattern list.
const LISTS = [
  PATTERNS,                                        // everything at once
  PATTERNS.filter(p => !p.includes('*')),          // plain only -> all Set
  PATTERNS.filter(p => p.includes('*')),           // wildcard only -> all rest
  ['example.com', '*.ads.example'],
  ['*.ads.example', 'example.com'],                // order must not matter
  ['', 'example.com'],                             // the empty pattern, kept on the slow path
  ['com'],                                         // a bare public suffix as a pattern
  []                                               // empty list short-circuits
];
let listDiffs = [];
for (const list of LISTS) {
  for (const d of DOMAINS) {
    const got = matchesIgnoreDomain(d, list);
    const want = oracle(d, list);
    if (got !== want) listDiffs.push(`[list of ${list.length}] ${JSON.stringify(d)}: got ${got} want ${want}`);
  }
}
check('mixed-list parity (plain/wildcard split)', listDiffs.length === 0,
  listDiffs.length ? listDiffs.slice(0, 4).join(' | ') : `${LISTS.length} lists x ${DOMAINS.length} domains`);

// 3. The direction a parent walk could get wrong: a pattern must match the
//    domain or its parents, and NOTHING else. Pinned explicitly because it is
//    the whole substitution -- 'example.com' must not match 'notexample.com'
//    (the dot) nor 'example.com.evil.net' (a parent is a suffix, not a prefix).
check('plain pattern matches domain and parents only',
  matchesIgnoreDomain('example.com', ['example.com']) === true &&
  matchesIgnoreDomain('a.b.example.com', ['example.com']) === true &&
  matchesIgnoreDomain('notexample.com', ['example.com']) === false &&
  matchesIgnoreDomain('example.com.evil.net', ['example.com']) === false &&
  matchesIgnoreDomain('example.co', ['example.com']) === false,
  'exact + subdomain true, prefix/suffix/near-miss false');

// 4. A list that GREW since it was indexed. No caller mutates one today, which
//    is exactly why a stale index would be silent if one ever did.
const growing = ['example.com'];
const beforeGrowth = matchesIgnoreDomain('tracker.net', growing);
growing.push('tracker.net');
const afterGrowth = matchesIgnoreDomain('tracker.net', growing);
growing.pop();
const afterShrink = matchesIgnoreDomain('tracker.net', growing);
check('an index does not go stale when its list changes',
  beforeGrowth === false && afterGrowth === true && afterShrink === false,
  `before ${beforeGrowth}, after push ${afterGrowth}, after pop ${afterShrink}`);

// 5. Two different lists must not share one index (the cache is keyed on the
//    array, so this is the check that it really is per-array).
const listA = ['a.example'], listB = ['b.example'];
check('per-list indexes stay separate',
  matchesIgnoreDomain('a.example', listA) === true &&
  matchesIgnoreDomain('a.example', listB) === false &&
  matchesIgnoreDomain('b.example', listB) === true,
  'A matches A, A does not match B');

// 6. Non-list inputs still short-circuit to false rather than throwing.
let threw = null;
try {
  for (const bad of [null, undefined, 'example.com', 42, {}, new Set(['example.com'])]) {
    if (matchesIgnoreDomain('example.com', bad) !== false) threw = `returned true for ${typeof bad}`;
  }
} catch (err) { threw = err.message; }
check('a non-array pattern list is false, not an exception', threw === null, threw || '6 shapes');

// 7. THE DELIBERATE DIFFERENCE. A non-string domain used to throw TypeError
//    from `domain.endsWith` once it reached a plain pattern; it now answers
//    false. False is what the callers want -- all of them read true as "drop
//    this domain" -- and this module already refuses to crash the output stage
//    over a bad ignore list. Pinned so the change stays a decision.
let oracleThrew = false;
try { oracle(undefined, ['example.com']); } catch (_) { oracleThrew = true; }
let newThrew = false, newResult = null;
try { newResult = matchesIgnoreDomain(undefined, ['example.com']); } catch (_) { newThrew = true; }
check('non-string domain: was a throw, is now false (intended)',
  oracleThrew === true && newThrew === false && newResult === false,
  `oracle threw: ${oracleThrew}, now: ${newThrew ? 'threw' : JSON.stringify(newResult)}`);

// 7b. The SECOND deliberate difference, found on re-review. A malformed list
//     entry used to make the verdict depend on its POSITION: `.some()` ran in
//     order, so [42, 'example.com'] threw for 'example.com' while
//     ['example.com', 42] returned true. The Set is consulted before the
//     per-pattern path, so order no longer decides. A list where nothing
//     matches still reaches the bad entry and still throws -- the loud case,
//     deliberately unchanged.
const verdictOf = (d, list) => {
  try { return matchesIgnoreDomain(d, list); } catch (_) { return 'threw'; }
};
check('a malformed entry no longer makes the verdict position-dependent',
  verdictOf('example.com', [42, 'example.com']) === true &&
  verdictOf('example.com', ['example.com', 42]) === true &&
  verdictOf('other.com', [42, 'example.com']) === 'threw',
  'matches either way; still throws when nothing matches');

// 8. Performance GATE, not a measurement. The parity checks above pass against
//    the old implementation by construction -- it is the oracle -- so without a
//    timing floor a straight revert leaves this whole suite green except for
//    check 7. This is the check with teeth against that.
//
//    The old matcher is O(domains x patterns) WITH a `'.' + pattern` allocation
//    per pair. Measured on this exact workload (4M pairs): 124ms before,
//    0.68ms after. The budget below sits between them by a wide margin in both
//    directions -- 36x the new figure, a fifth of the old one -- so it catches a
//    reintroduced per-pair scan without policing milliseconds on a loaded
//    machine. Calibrated at 2000x2000 rather than larger because the gap grows
//    with scale (184x here, 708x at 4000x4000); this is the hardest case for
//    the gate, not the easiest.
const bigList = [];
for (let i = 0; i < 2000; i++) bigList.push(`ignored${i}.example.com`);
const bigDomains = [];
for (let i = 0; i < 2000; i++) bigDomains.push(`cdn${i}.host${i % 40}.example.net`);
matchesIgnoreDomain(bigDomains[0], bigList);           // build the index first
const t0 = process.hrtime.bigint();
let hits = 0;
for (const d of bigDomains) if (matchesIgnoreDomain(d, bigList)) hits++;
const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
const BUDGET_MS = 25;
check('2000 domains x 2000 patterns stays off the per-pair path',
  elapsedMs < BUDGET_MS && hits === 0,
  `${elapsedMs.toFixed(1)}ms (budget ${BUDGET_MS}ms), ${hits} hits`);

// 9. ...and the fast path must still be answering the question, not skipping
//    it: the same scale with patterns that DO match.
const bigHitList = bigList.slice();
bigHitList[1500] = 'host7.example.net';
const hitCount = bigDomains.filter(d => matchesIgnoreDomain(d, bigHitList)).length;
check('the fast path still matches at scale', hitCount === 50,
  `${hitCount} of 2000 domains ignored (expected 50: host7 appears every 40th)`);

console.log(failures === 0 ? `\nAll ${checks} check(s) passed` : `\n${failures} of ${checks} check(s) FAILED`);
process.exit(failures === 0 ? 0 : 1);
