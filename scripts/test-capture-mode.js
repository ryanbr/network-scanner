#!/usr/bin/env node
/**
 * test-capture-mode.js — pins `nwss.js --har` and lib/capture.js.
 *
 * Every check here is a bug that actually happened while building the flag:
 *  - a multi-URL site emitted its rules once PER URL, because a capture was
 *    matched per configured URL rather than once per site. A capture is a
 *    single page load.
 *  - the output-format flags were silently ignored, because formatRules() was
 *    handed {} instead of the globalOptions the live path builds. Every format
 *    emitted adblock syntax and looked plausible.
 *  - a positional config file was ignored unless an optional .nwssconfig
 *    existed, so the scan ran against config.json with no warning. That is a
 *    pre-existing nwss bug this flag kept tripping over.
 *
 *   node scripts/test-capture-mode.js        # ~5s, no browser, no network
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');
const { sniffFormat, parseCapture, selectSitesForCapture, pageUrlForSite, matchEntries } = require('../lib/capture');

// Child mode for the retention check at the end of this file: hammer
// rootDomainForHost with hosts cut out of long urls, force a collection, and
// print the heap still held. A separate process because retention is only
// observable after a forced gc, and --expose-gc is not on by default.
if (process.env.NWSS_HAR_MEMCHILD && process.argv[2] === '--memcheck') {
  const { rootDomainForHost } = require('../lib/har');
  const N = 20000, QS = 4000;
  if (global.gc) { global.gc(); global.gc(); }
  const before = process.memoryUsage().heapUsed;
  for (let i = 0; i < N; i++) {
    // The url is built, parsed and dropped inside the loop: nothing but the
    // cache can be holding it afterwards.
    const url = `https://cdn${i}.host${i}.example.com/px?d=` + 'a'.repeat(QS);
    rootDomainForHost(new URL(url).hostname);
  }
  if (global.gc) { global.gc(); global.gc(); }
  const after = process.memoryUsage().heapUsed;
  console.log(((after - before) / 1048576).toFixed(2));
  process.exit(0);
}

let pass = 0, fail = 0;
const check = (name, got, want) => {
  const ok = JSON.stringify(got) === JSON.stringify(want);
  if (ok) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; console.log(`  FAIL ${name}\n         got  ${JSON.stringify(got)}\n         want ${JSON.stringify(want)}`); }
};

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nwss-capture-'));
const F = n => path.join(dir, n);
const NWSS = path.join(__dirname, '..', 'nwss.js');

// ---- fixtures -------------------------------------------------------------
const harEntry = (url, dest, mime, status = 200) => ({
  request: { url, method: 'GET', headers: [{ name: 'Sec-Fetch-Dest', value: dest }] },
  response: { status, content: { mimeType: mime } }
});
const HAR = {
  log: {
    version: '1.2',
    creator: { name: 'test-fixture', version: '1' },
    pages: [{ title: 'https://example.test/' }],
    entries: [
      harEntry('https://example.test/', 'document', 'text/html'),
      harEntry('https://tracker.invalid/script/abcdefghij.js', 'script', 'application/javascript'),
      harEntry('https://other.invalid/script/klmnopqrst.js', 'script', 'application/javascript'),
      harEntry('https://cdn.example.test/app.js', 'script', 'application/javascript'),
      // status 0 == the USER'S content blocker cancelled it. Whether this
      // becomes a rule is what even_blocked decides.
      harEntry('https://blockedbyubo.invalid/script/uvwxyzabcd.js', 'script', '', 0)
    ]
  }
};
const harPath = F('capture.har');
fs.writeFileSync(harPath, JSON.stringify(HAR));

const CONFIG = {
  ignoreDomains: [],
  sites: [
    { url: 'https://unrelated.test/', filterRegex: '\\.js$' },
    {
      // TWO urls on purpose: the duplication bug only shows with more than one.
      url: ['https://example.test/deep/page', 'https://example.test/'],
      filterRegex: '\\/[a-z]{8,12}\\.js$',
      firstParty: false
    }
  ]
};
const cfgPath = F('config.json');
fs.writeFileSync(cfgPath, JSON.stringify(CONFIG, null, 2));

const run = (args) => {
  try {
    return execFileSync(process.execPath, [NWSS, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) {
    return (e.stdout || '') + (e.stderr || '');
  }
};
const outLines = file => fs.existsSync(file)
  ? fs.readFileSync(file, 'utf8').split('\n').map(l => l.trim()).filter(Boolean) : [];

console.log('\ncapture mode (--har)\n');

// ---- format sniffing ------------------------------------------------------
check('sniffs a HAR', sniffFormat(harPath), 'har');
const netlogPath = F('n.json');
fs.writeFileSync(netlogPath, '{"constants":{"logEventTypes":{},"logSourceType":{},"netError":{}},\n"events": [\n]\n}\n');
check('sniffs a net-log', sniffFormat(netlogPath), 'netlog');
const mozPath = F('m.moz_log');
fs.writeFileSync(mozPath, '2026-01-01 00:00:00.000 UTC - [Parent 1: Main Thread]: E/nsHttp uri=https://a.test/\r\n');
check('sniffs a MOZ_LOG', sniffFormat(mozPath), 'mozlog');
check('rejects a non-capture', sniffFormat(cfgPath), null);

let threw = '';
try { parseCapture(F('nope.har')); } catch (e) { threw = e.message; }
check('missing file gives an actionable error', /not found/.test(threw), true);

// ---- site selection -------------------------------------------------------
const cap = parseCapture(harPath);
check('auto-selects the site matching the captured page',
  selectSitesForCapture(CONFIG.sites, cap, null).length, 1);
check('auto-selection picks the RIGHT site',
  selectSitesForCapture(CONFIG.sites, cap, null)[0].filterRegex, '\\/[a-z]{8,12}\\.js$');
check('selector by index', selectSitesForCapture(CONFIG.sites, cap, '0')[0].url, 'https://unrelated.test/');
check('selector by substring', selectSitesForCapture(CONFIG.sites, cap, 'example.test').length, 1);
check('no match returns nothing rather than every site',
  selectSitesForCapture([{ url: 'https://nowhere.test/' }], cap, null).length, 0);

// ---- end to end -----------------------------------------------------------
const out1 = F('rules1.txt');
run([cfgPath, '--har', harPath, '--output', out1, '--silent']);
const rules1 = outLines(out1);
check('rules are produced from the capture', rules1.length > 0, true);
check('third-party loader hosts matched', rules1.sort(), ['||other.invalid^', '||tracker.invalid^']);
// The duplication bug: two configured URLs must not double the rules.
check('a multi-URL site emits each rule ONCE', rules1.length, new Set(rules1).size);

// The format bug: --plain must actually change the output.
const out2 = F('rules2.txt');
run([cfgPath, '--har', harPath, '--output', out2, '--plain', '--silent']);
check('--plain is honoured (globalOptions threaded)', outLines(out2).sort(), ['other.invalid', 'tracker.invalid']);

const out3 = F('rules3.txt');
run([cfgPath, '--har', harPath, '--output', out3, '--dnsmasq', '--silent']);
check('--dnsmasq is honoured', outLines(out3).some(l => l.startsWith('local=/')), true);

// The positional-config bug: the file named on the command line must be used.
// If it were ignored, nwss would fall back to its own config.json, whose sites
// do not match this capture -- so it would exit with the no-match error.
const posOut = run([cfgPath, '--har', harPath, '--site', '1', '--output', F('r4.txt')]);
check('positional config file is honoured, not config.json',
  /No site in the config matches/.test(posOut), false);

// Refusing to guess is the designed behaviour, not an accident.
fs.writeFileSync(F('lonely.json'), JSON.stringify({ sites: [{ url: 'https://nowhere.test/' }] }));
check('a capture matching no site is refused, not guessed',
  /No site in the config matches/.test(run([F('lonely.json'), '--har', harPath])), true);

const badCap = run([cfgPath, '--har', cfgPath]);
check('a non-capture file is refused with a useful message',
  /not a recognised capture/.test(badCap), true);

// ---- filterRegex as an ARRAY, as the live scan accepts --------------------
// `new RegExp(array)` coerces the array to a comma-joined string, so
// ["a$","b$"] compiled to /a$,b$/ and matched NOTHING -- silently, with every
// url still counted as "considered". Found on a real site whose loader token
// (36 chars) needed a second pattern: 2071 considered, 0 matched.
const arrCfg = {
  ignoreDomains: [],
  sites: [{
    url: 'https://example.test/',
    filterRegex: ['\\/[a-z]{8,12}\\.js$', '\\/script\\/[A-Za-z0-9]{20,48}\\.js$'],
    firstParty: false
  }]
};
const arrHar = {
  log: {
    version: '1.2', creator: { name: 't', version: '1' },
    pages: [{ title: 'https://example.test/' }],
    entries: [
      harEntry('https://example.test/', 'document', 'text/html'),
      harEntry('https://first.invalid/abcdefghij.js', 'script', 'application/javascript'),
      harEntry('https://second.invalid/script/ABCDEFGHIJKLMNOPQRSTUV.js', 'script', 'application/javascript'),
      harEntry('https://neither.invalid/x.js', 'script', 'application/javascript')
    ]
  }
};
const arrHarPath = F('arr.har'); fs.writeFileSync(arrHarPath, JSON.stringify(arrHar));
const arrCfgPath = F('arr-cfg.json'); fs.writeFileSync(arrCfgPath, JSON.stringify(arrCfg));
const arrOut = F('arr-out.txt');
run([arrCfgPath, '--har', arrHarPath, '--site', '0', '--output', arrOut, '--silent']);
check('array filterRegex matches ANY pattern by default', outLines(arrOut).sort(),
  ['||first.invalid^', '||second.invalid^']);

// regex_and flips it to ALL, as it does for the live path.
const andCfg = JSON.parse(JSON.stringify(arrCfg));
andCfg.sites[0].regex_and = true;
const andCfgPath = F('and-cfg.json'); fs.writeFileSync(andCfgPath, JSON.stringify(andCfg));
const andOut = F('and-out.txt');
run([andCfgPath, '--har', arrHarPath, '--site', '0', '--output', andOut, '--silent']);
check('regex_and requires ALL patterns', outLines(andOut), []);

// ---- naming a DIRECTORY uses the newest capture, not all of them --------
// Capture filenames are timestamped so runs never overwrite each other, which
// means a fixed command has to name the folder. Reading every capture in it is
// NOT the same thing: it merged separate page loads into one result (two real
// runs of 350 and 288 requests came back as 498).
const capDir = F('captures');
fs.mkdirSync(capDir);
const older = path.join(capDir, 'ff-000000-000000.log.moz_log');
const newer = path.join(capDir, 'ff-111111-111111.log.moz_log');
const mozLines = urls => urls.map(u =>
  `2026-01-01 00:00:00.000 UTC - [Parent 1: Main Thread]: E/nsHttp uri=${u}`).join('\r\n') + '\r\n';
fs.writeFileSync(older, mozLines(['https://example.test/', 'https://old-only.invalid/script/aaaaaaaaaa.js']));
fs.writeFileSync(newer, mozLines(['https://example.test/', 'https://new-only.invalid/script/bbbbbbbbbb.js']));
// A per-process sibling of the newer run must be included with it...
fs.writeFileSync(path.join(capDir, 'ff-111111-111111.log.child-3.moz_log'),
  mozLines(['https://sibling.invalid/script/cccccccccc.js']));
const old_t = new Date(Date.now() - 60000);
fs.utimesSync(older, old_t, old_t);

const dirCap = parseCapture(capDir);
const dirHosts = dirCap.entries.map(e => e.host);
check('a directory resolves to the NEWEST capture', dirHosts.includes('new-only.invalid'), true);
check('and does not merge the older one', dirHosts.includes('old-only.invalid'), false);
check("the newest run's own child logs are still included", dirHosts.includes('sibling.invalid'), true);
check('the resolved file is reported', path.basename(dirCap.filePath), 'ff-111111-111111.log.moz_log');

let dirThrew = '';
try { parseCapture(F('emptydir')); } catch (e) { dirThrew = e.message; }
fs.mkdirSync(F('emptydir'));
try { parseCapture(F('emptydir')); } catch (e) { dirThrew = e.message; }
check('an empty directory says so', /no capture found/.test(dirThrew), true);

// ---- even_blocked, and the two tools agreeing --------------------------
// har-rules.js and `nwss --har` read the same config and the same capture, so
// they must produce the same rules. They did not: har-rules excluded blocked
// requests while nwss honoured the site's even_blocked, so the same inputs gave
// different answers depending on which tool you reached for.
const HAR_RULES = path.join(__dirname, 'har-rules.js');
const runHarRules = (cfg, sel, har = harPath) => {
  let out;
  try {
    out = execFileSync(process.execPath, [HAR_RULES, har, '--config', cfg, '--site', String(sel)],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) { out = (e.stdout || '') + (e.stderr || ''); }
  const i = out.indexOf('rules:');
  return i === -1 ? [] : out.slice(i).split('\n').map(l => l.trim()).filter(l => l.startsWith('||')).sort();
};

for (const evenBlocked of [false, true]) {
  const cfg = JSON.parse(JSON.stringify(CONFIG));
  cfg.sites[1].even_blocked = evenBlocked;
  const cfgFile = F(`cfg-eb-${evenBlocked}.json`);
  fs.writeFileSync(cfgFile, JSON.stringify(cfg));

  const outFile = F(`eb-${evenBlocked}.txt`);
  run([cfgFile, '--har', harPath, '--site', '1', '--output', outFile, '--silent']);
  const viaNwss = outLines(outFile).sort();
  const viaHarRules = runHarRules(cfgFile, 1);

  check(`even_blocked:${evenBlocked} -- blocked host ${evenBlocked ? 'included' : 'excluded'}`,
    viaNwss.includes('||blockedbyubo.invalid^'), evenBlocked);
  check(`even_blocked:${evenBlocked} -- har-rules.js and nwss --har agree`,
    viaHarRules, viaNwss);
}

// ---- Chrome "Preserve log": one page per navigation -----------------------
// A HAR recorded with Preserve log carries several pages, and pageUrl is
// pages[0]. Using that for first/third-party made the SCANNED site read as
// third-party, so with firstParty:false it was published as a rule for itself.
// The page used for party must be the one belonging to THIS site.
{
  const pagesHar = F('preservelog.har');
  const mk = pages => ({
    log: {
      version: '1.2',
      creator: { name: 'WebInspector', version: '537.36' },
      pages,
      entries: [
        harEntry('https://target.invalid/article', 'document', 'text/html'),
        harEntry('https://third.invalid/a.js', 'script', 'application/javascript')
      ]
    }
  });
  // pages[0] is an EARLIER, unrelated navigation -- the trap.
  fs.writeFileSync(pagesHar, JSON.stringify(mk([
    { id: 'page_1', title: 'https://unrelated.invalid/', pageTimings: {} },
    { id: 'page_2', title: 'https://target.invalid/article', pageTimings: {} }
  ])));
  const singleHar = F('singlepage.har');
  fs.writeFileSync(singleHar, JSON.stringify(mk([
    { id: 'page_1', title: 'https://target.invalid/article', pageTimings: {} }
  ])));

  check('parseCapture exposes every page, not just the first',
    parseCapture(pagesHar).pageUrls,
    ['https://unrelated.invalid/', 'https://target.invalid/article']);
  check('pageUrlForSite picks the page belonging to the site',
    pageUrlForSite(parseCapture(pagesHar), ['https://target.invalid/article']),
    'https://target.invalid/article');
  check('pageUrlForSite reports nothing when no page matches',
    pageUrlForSite(parseCapture(pagesHar), ['https://elsewhere.invalid/']), '');

  const cfg3p = F('cfg3p.json');
  fs.writeFileSync(cfg3p, JSON.stringify({ sites: [{
    url: 'https://target.invalid/article', filterRegex: '.',
    firstParty: false, thirdParty: true
  }] }));
  const rulesOf = har => run(['--custom-json', cfg3p, '--har', har, '--site', 'target.invalid'])
    .split('\n').map(l => l.trim()).filter(l => l.startsWith('||')).sort();

  // The regression: the scanned site must never be emitted as its own rule.
  check('preserve-log HAR does not publish the scanned site as a rule',
    rulesOf(pagesHar).includes('||target.invalid^'), false);
  check('preserve-log HAR matches the single-page HAR exactly',
    rulesOf(pagesHar), rulesOf(singleHar));

  // har-rules.js must agree with nwss --har on a MULTI-PAGE har too. The
  // existing agreement check uses a single-page fixture, so it could not see
  // har-rules.js still deciding party from pages[0].
  check('har-rules.js and nwss --har agree on a preserve-log HAR',
    runHarRules(cfg3p, 'target.invalid', pagesHar), rulesOf(pagesHar));
}

// ---- output_regex in the capture path --------------------------------------
// The flag was honoured by the live scan and silently ignored from a capture:
// `output_regex` had zero references in lib/har.js, so the same config produced
// a narrowed ||host/path/ rule live and a whole-host ||host^ rule from a MOZ_LOG
// or HAR. Both now go through outputKeyFromUrl(), so these checks pin the shared
// contract from the capture side; the four unit checks below pin the helper
// itself, including the two mis-written patterns it must refuse.
{
  const orHar = F('or.har');
  fs.writeFileSync(orHar, JSON.stringify({ log: {
    version: '1.2',
    creator: { name: 'WebInspector', version: '537.36' },
    pages: [{ id: 'page_1', title: 'https://target.invalid/', pageTimings: {} }],
    entries: [
      harEntry('https://target.invalid/', 'document', 'text/html'),
      harEntry('https://a.invalid/script/abcdefgh1234.js', 'script', 'application/javascript'),
      harEntry('https://b.invalid/other/abcdefgh1234.js', 'script', 'application/javascript'),
      harEntry('https://deep.sub.c.invalid/other/abcdefgh1234.js', 'script', 'application/javascript')
    ]
  } }));

  const mkCfg = (name, outputRegex) => {
    const f = F(name);
    const site = {
      url: 'https://target.invalid/', filterRegex: '\\/[A-Za-z0-9]{8,12}\\.js$',
      firstParty: false, thirdParty: true
    };
    if (outputRegex !== undefined) site.output_regex = outputRegex;
    fs.writeFileSync(f, JSON.stringify({ sites: [site] }));
    return f;
  };
  const rulesOf = cfg => run(['--custom-json', cfg, '--har', orHar, '--site', 'target.invalid'])
    .split('\n').map(l => l.trim()).filter(l => l.startsWith('||')).sort();

  // Baseline: no output_regex, so both hosts emit as whole hosts.
  check('capture: no output_regex emits whole hosts',
    rulesOf(mkCfg('or-none.json', undefined)),
    ['||a.invalid^', '||b.invalid^', '||c.invalid^']);

  // The fix: a host+path capture narrows the matching URL's rule, and the URL
  // the pattern does NOT match still emits its whole host rather than vanishing.
  check('capture: output_regex narrows the matching url and falls back on the rest',
    rulesOf(mkCfg('or-path.json', '^https?:\\/\\/([^\\/]+\\/script\\/)')),
    ['||a.invalid/script/', '||b.invalid^', '||c.invalid^']);

  // A HOST-ONLY capture must NOT narrow the host -- it falls back. This is the
  // documented gate, and the reason output_regex cannot be used to collapse
  // 1.host.site.com and ab.n.host.site.com onto ||host.site.com^.
  //
  // deep.sub.c.invalid is in the fixture so this check DISCRIMINATES: the
  // capture is the full host, the fallback is the registrable domain, so they
  // are different strings. Written first with a capture equal to its own
  // fallback, it passed with the gate deleted -- a check that cannot fail.
  check('capture: a host-only output_regex capture falls back to the normal key',
    rulesOf(mkCfg('or-host.json', '^https?:\\/\\/([^\\/]+)')),
    ['||a.invalid^', '||b.invalid^', '||c.invalid^']);

  // A pattern that swallows the scheme makes the host part read "https:", which
  // has no dot, so it is refused rather than emitted as a garbage rule.
  check('capture: an output_regex capture including the scheme falls back',
    rulesOf(mkCfg('or-scheme.json', '^(https?:\\/\\/[^\\/]+\\/script\\/)')),
    ['||a.invalid^', '||b.invalid^', '||c.invalid^']);

  // An uncompilable pattern must disable the feature for the site, not throw and
  // lose every other rule in the run.
  check('capture: an invalid output_regex is ignored, other rules survive',
    rulesOf(mkCfg('or-bad.json', '([unclosed')),
    ['||a.invalid^', '||b.invalid^', '||c.invalid^']);

  // The parity this change exists for: har-rules.js and nwss --har must agree
  // under output_regex, as they already do without it.
  check('har-rules.js and nwss --har agree under output_regex',
    runHarRules(mkCfg('or-path2.json', '^https?:\\/\\/([^\\/]+\\/script\\/)'), 'target.invalid', orHar),
    rulesOf(mkCfg('or-path.json', '^https?:\\/\\/([^\\/]+\\/script\\/)')));

  // The shared helper itself, including the group-1-vs-whole-match rule.
  const { outputKeyFromUrl } = require('../lib/output');
  const U = 'https://a.invalid/script/x.js';
  check('helper: host+path capture is used',
    outputKeyFromUrl(U, /^https?:\/\/([^/]+\/script\/)/, 'a.invalid'), 'a.invalid/script/');
  check('helper: whole match is used when there is no capture group',
    outputKeyFromUrl(U, /a\.invalid\/script\//, 'a.invalid'), 'a.invalid/script/');
  // fallback deliberately UNLIKE the capture, for the same discrimination reason
  check('helper: host-only capture falls back',
    outputKeyFromUrl('https://x.a.invalid/script/x.js', /^https?:\/\/([^/]+)/, 'a.invalid'),
    'a.invalid');
  check('helper: no regex and no url both fall back',
    [outputKeyFromUrl(U, null, 'a.invalid'), outputKeyFromUrl('', /x/, 'a.invalid')],
    ['a.invalid', 'a.invalid']);
}

// ---- subDomains accepted as 1 AND true ------------------------------------
// nwss.js keyed this off `subDomains === 1` while matchEntries() accepted 1 or
// true, so "subDomains": true preserved subdomains in a rule built from a
// capture and was silently ignored in a live scan of the same config. The
// README documents the field as `0 or 1`, which is what makes `true` plausible
// to write. Both now call useSubDomainsFor().
{
  const { useSubDomainsFor } = require('../lib/har');
  check('useSubDomainsFor accepts 1', useSubDomainsFor({ subDomains: 1 }), true);
  check('useSubDomainsFor accepts true', useSubDomainsFor({ subDomains: true }), true);
  check('useSubDomainsFor rejects 0', useSubDomainsFor({ subDomains: 0 }), false);
  check('useSubDomainsFor rejects false', useSubDomainsFor({ subDomains: false }), false);
  check('useSubDomainsFor defaults to off', useSubDomainsFor({}), false);

  // End to end from a capture, so the two spellings must agree in the OUTPUT
  // and not merely in the predicate.
  const sdHar = F('sd.har');
  fs.writeFileSync(sdHar, JSON.stringify({ log: {
    version: '1.2',
    creator: { name: 'WebInspector', version: '537.36' },
    pages: [{ id: 'page_1', title: 'https://target.invalid/', pageTimings: {} }],
    entries: [
      harEntry('https://target.invalid/', 'document', 'text/html'),
      harEntry('https://deep.sub.ads.invalid/abcdefgh1234.js', 'script', 'application/javascript')
    ]
  } }));
  const sdRules = v => {
    const f = F(`sd-${String(v)}.json`);
    const site = {
      url: 'https://target.invalid/', filterRegex: '\\/[A-Za-z0-9]{8,12}\\.js$',
      firstParty: false, thirdParty: true
    };
    if (v !== undefined) site.subDomains = v;
    fs.writeFileSync(f, JSON.stringify({ sites: [site] }));
    return run(['--custom-json', f, '--har', sdHar, '--site', 'target.invalid'])
      .split('\n').map(l => l.trim()).filter(l => l.startsWith('||')).sort();
  };
  check('capture: subDomains omitted keys on the registrable domain',
    sdRules(undefined), ['||ads.invalid^']);
  check('capture: subDomains 1 preserves the full host',
    sdRules(1), ['||deep.sub.ads.invalid^']);
  check('capture: subDomains true preserves the full host too',
    sdRules(true), ['||deep.sub.ads.invalid^']);
  check('capture: both spellings agree', sdRules(1), sdRules(true));

  // The live-scan half cannot be exercised offline -- it needs a browser -- so
  // this pins the SOURCE instead: nwss.js must route through the shared
  // predicate and must not reintroduce a bare `subDomains === 1` comparison.
  // A drift canary, not a behaviour test, and the only offline check that can
  // see a re-divergence of the live path.
  const nwssSrc = fs.readFileSync(path.join(__dirname, '..', 'nwss.js'), 'utf8');
  check('nwss.js uses the shared subDomains predicate',
    nwssSrc.includes('useSubDomainsFor({ subDomains })'), true);
  check('nwss.js has no bare `subDomains === 1` comparison left',
    /subDomains\s*===\s*1/.test(nwssSrc), false);
}

// ---- a /.../-wrapped pattern compiles the same in both paths ---------------
// Found on re-review. nwss.js's getCompiledRegex() strips the wrapper; lib/har.js
// called new RegExp() directly, so "/x/" became the regex x live and \/x\/ from
// a capture -- which requires a literal leading slash and a slash after the
// anchor, matching nothing. The site would just stop producing rules, silently.
{
  const wrapHar = F('wrap.har');
  fs.writeFileSync(wrapHar, JSON.stringify({ log: {
    version: '1.2',
    creator: { name: 'WebInspector', version: '537.36' },
    pages: [{ id: 'page_1', title: 'https://target.invalid/', pageTimings: {} }],
    entries: [
      harEntry('https://target.invalid/', 'document', 'text/html'),
      harEntry('https://ads.invalid/abcdefgh1234.js', 'script', 'application/javascript')
    ]
  } }));
  const wrapRules = fr => {
    const f = F(`wrap-${Buffer.from(fr).toString('hex').slice(0, 10)}.json`);
    fs.writeFileSync(f, JSON.stringify({ sites: [{
      url: 'https://target.invalid/', filterRegex: fr, firstParty: false, thirdParty: true
    }] }));
    return run(['--custom-json', f, '--har', wrapHar, '--site', 'target.invalid'])
      .split('\n').map(l => l.trim()).filter(l => l.startsWith('||')).sort();
  };
  const bare = '\\/[A-Za-z0-9]{8,12}\\.js$';
  check('capture: a bare filterRegex matches', wrapRules(bare), ['||ads.invalid^']);
  check('capture: the same pattern /.../-wrapped matches identically',
    wrapRules(`/${bare}/`), ['||ads.invalid^']);
  check('capture: wrapped and bare agree', wrapRules(`/${bare}/`), wrapRules(bare));
}

// ---- a WILDCARD ignoreDomains entry filters from a capture too -------------
// README documents ignoreDomains as supporting wildcards (`*.ads.com`), and the
// live path implements them (an exact Set plus a compiled-wildcard list). The
// capture path re-implemented the rule inline as exact-or-subdomain only, so a
// wildcard entry was honoured in a live scan and silently INERT from a capture:
// the host was published from `--har` and from har-rules.js while the same
// config dropped it live. Latent rather than live -- no config in the tree uses
// a wildcard, and a plain parent entry already covers subdomains -- but it is
// the same class as `subDomains: true` and `output_regex` before them, so it is
// closed the same way: one shared predicate, both paths calling it.
{
  const entries = [
    { host: 'tracker.ads.invalid', url: 'https://tracker.ads.invalid/a.js', resourceType: 'script', rootDomain: 'ads.invalid', blocked: false },
    { host: 'ads.invalid',         url: 'https://ads.invalid/b.js',         resourceType: 'script', rootDomain: 'ads.invalid', blocked: false },
    { host: 'other.invalid',       url: 'https://other.invalid/c.js',       resourceType: 'script', rootDomain: 'other.invalid', blocked: false }
  ];
  const site = { filterRegex: '\\.js$', firstParty: false, thirdParty: true, subDomains: 1 };
  const matched = ig => [...matchEntries(entries, site, {
    pageUrl: 'https://page.invalid/', ignoreDomains: ig
  }).matchedDomains].sort();

  check('capture: no ignoreDomains keeps every host',
    matched([]), ['ads.invalid', 'other.invalid', 'tracker.ads.invalid']);
  // Plain patterns must behave exactly as the inline version did, or this is a
  // regression dressed as a fix: matchesIgnoreDomain's non-wildcard branch is
  // `domain === pattern || domain.endsWith('.' + pattern)`, the same expression.
  check('capture: a plain entry still drops the host and its subdomains',
    matched(['ads.invalid']), ['other.invalid']);
  check('capture: a plain entry is not a suffix match on an unrelated host',
    matched(['ds.invalid']), ['ads.invalid', 'other.invalid', 'tracker.ads.invalid']);
  check('capture: *.ads.invalid drops the subdomain and the apex',
    matched(['*.ads.invalid']), ['other.invalid']);
  check('capture: ads.* drops the apex only',
    matched(['ads.*']), ['other.invalid', 'tracker.ads.invalid']);
  check('capture: an interior wildcard drops just what it matches',
    matched(['tr*.ads.invalid']), ['ads.invalid', 'other.invalid']);

  // Source canary, same reasoning as the subDomains one above: lib/har.js must
  // route through the shared matcher rather than growing its own copy again.
  const harSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'har.js'), 'utf8');
  check('lib/har.js uses the shared ignoreDomains matcher',
    harSrc.includes('matchesIgnoreDomain(e.host, ignoreDomains)'), true);
  check('lib/har.js has no inline ignoreDomains re-implementation left',
    /ignoreDomains\.some\s*\(/.test(harSrc), false);
}

// ---- blocked / blockDomainsByUrl / ignoreDomainsByUrl on the capture path ---
// All three were read ONLY by the live request handler, which the capture branch
// returns long before reaching, so one config produced different results
// depending on which path ran it. Measured in the field: a 245-entry `blocked`
// list including the exact bait under investigation, inert for eight days while
// that bait answered 200 in every capture taken.
//
// What a recording CAN reproduce is the verdict, not the side effect: it cannot
// be made to fetch a different host, so blocking one here never reveals the next
// host in a fallback chain the way request.abort() does live. These checks pin
// the verdict half; the other half is why a live scan exists.
{
  const e = (host, path, root) => ({
    host, url: `https://${host}${path}`, rootDomain: root || host,
    resourceType: 'script', blocked: false
  });
  const entries = [
    e('ads.invalid', '/a.js'),
    e('cdn.invalid', '/b.js'),
    e('player.invalid', '/jwplayer.js')
  ];
  const site = { filterRegex: '\\.js$', firstParty: false, thirdParty: true };
  const run = opts => [...matchEntries(entries, site, Object.assign(
    { pageUrl: 'https://page.invalid/' }, opts)).matchedDomains].sort();

  check('capture: baseline matches every host',
    run({}), ['ads.invalid', 'cdn.invalid', 'player.invalid']);

  // `blocked`: live aborts these, so a capture must treat them as blocked and
  // let even_blocked decide -- not silently keep them as ordinary traffic.
  check('capture: a host in `blocked` is treated as blocked',
    run({ blocked: ['ads.invalid'] }), ['cdn.invalid', 'player.invalid']);
  check('capture: even_blocked keeps a `blocked` host, as it does live',
    run({ blocked: ['ads.invalid'], includeBlocked: true }),
    ['ads.invalid', 'cdn.invalid', 'player.invalid']);
  // `blocked` is a REGEX list tested against the full url -- what --help
  // documents and what the live path does (nwss.js: allBlockedRegexes[i]
  // .test(reqUrl)). So a URL-shaped entry must block, which is the whole point
  // of the key for an anti-adblock bait, and it did not: matched against the
  // HOSTNAME through the ignoreDomains matcher, only a bare hostname ever
  // agreed with the live path.
  check('capture: a URL-shaped `blocked` regex blocks, as it does live',
    run({ blocked: ['https:\\/\\/ads\\.invalid\\/a\\.js'] }),
    ['cdn.invalid', 'player.invalid']);
  check('capture: an alternation in `blocked` blocks every branch',
    run({ blocked: ['(ads|cdn)\\.invalid'] }), ['player.invalid']);
  // A path-only pattern cannot work against a hostname at all, so this is the
  // shape that proves the match is against the url rather than the host.
  check('capture: a path-only `blocked` regex blocks',
    run({ blocked: ['\\/jwplayer\\.js$'] }), ['ads.invalid', 'cdn.invalid']);

  // This check used to assert the OPPOSITE: that a wildcard entry in `blocked`
  // globbed hostnames, with the comment "wildcards come free by reusing
  // output.js's matcher". Free, but wrong -- the live path compiles `blocked`
  // with new RegExp(), where '*.invalid' throws "Nothing to repeat" and is
  // dropped, so a wildcard entry has never blocked anything on a live scan and
  // is documented nowhere. Honouring it on one path only is the divergence this
  // file exists to prevent, so it is now dropped on BOTH -- and loudly, since a
  // silently ignored block entry is the failure mode the verdict-only banner
  // was added for. Wildcards remain supported in ignoreDomains, where they ARE
  // documented and where the live path honours them (checked above).
  const warned = [];
  const realWarn = console.warn;
  console.warn = (...a) => warned.push(a.join(' '));
  const wildResult = run({ blocked: ['*.invalid'] });
  console.warn = realWarn;
  check('capture: a wildcard in `blocked` is dropped, as it is live',
    wildResult, ['ads.invalid', 'cdn.invalid', 'player.invalid']);
  check('capture: ...and the dropped pattern is reported, not silent',
    warned.length === 1 && warned[0].includes('*.invalid') && /blocked/.test(warned[0]), true);

  // blockDomainsByUrl: same verdict, selected by url instead of host.
  check('capture: blockDomainsByUrl blocks by url pattern',
    run({ blockDomainsByUrl: ['\\/b\\.js$'] }), ['ads.invalid', 'player.invalid']);

  // ...and it blocks the whole DOMAIN, not just the matching url. Live, one
  // matching url puts that request's registrable domain into
  // _dynamicallyBlockedDomains and every later request on it or a subdomain is
  // aborted; the capture path marked only the matching urls, so the key read as
  // "block this domain, identified by one of its urls" and behaved as "block
  // these urls". A separate entry set, because the one above has a single url
  // per host and so cannot tell the two readings apart.
  {
    const d = (host, path) => ({
      host, url: `https://${host}${path}`,
      rootDomain: host.split('.').slice(-2).join('.'),
      resourceType: 'script', blocked: false
    });
    const spread = [
      d('ads.invalid', '/trigger.js'),    // matches the pattern
      d('ads.invalid', '/innocent.js'),   // same host, does NOT match
      d('cdn.ads.invalid', '/sub.js'),    // subdomain of the blocked root
      d('safe.invalid', '/x.js')          // unrelated
    ];
    const runSpread = opts => [...matchEntries(spread, site, Object.assign(
      { pageUrl: 'https://page.invalid/' }, opts)).matchedDomains].sort();
    check('capture: blockDomainsByUrl baseline sees every domain',
      runSpread({}), ['ads.invalid', 'safe.invalid']);
    check('capture: blockDomainsByUrl blocks the whole domain, as it does live',
      runSpread({ blockDomainsByUrl: ['\\/trigger\\.js$'] }), ['safe.invalid']);
    // Entry ORDER must not decide it: live the set applies for the rest of the
    // scan, so a recording -- which holds every url up front -- has to collect
    // the set before filtering. With the trigger LAST, a during-the-loop
    // implementation would let the earlier requests through.
    const reversed = [...spread].reverse();
    const runRev = opts => [...matchEntries(reversed, site, Object.assign(
      { pageUrl: 'https://page.invalid/' }, opts)).matchedDomains].sort();
    check('capture: ...regardless of where the triggering url sits',
      runRev({ blockDomainsByUrl: ['\\/trigger\\.js$'] }), ['safe.invalid']);
  }

  // The STRING form of either key used to crash the capture path outright --
  // `(blockDomainsByUrl || []).map(...)` is a TypeError on a string -- while
  // the live path has always coerced it (compilePatternList's string guard).
  // Both now go through that same guard, so a config written in the documented
  // string form reaches the same verdict on both paths instead of killing one.
  check('capture: blockDomainsByUrl as a string is one pattern, not a crash',
    run({ blockDomainsByUrl: '\\/b\\.js$' }), ['ads.invalid', 'player.invalid']);
  check('capture: ignoreDomainsByUrl as a string is one pattern, not a crash',
    run({ ignoreDomainsByUrl: '\\/jwplayer\\.js' }), ['ads.invalid', 'cdn.invalid']);

  // ignoreDomainsByUrl is pure analysis and so is reproduced exactly.
  check('capture: ignoreDomainsByUrl drops the matching root',
    run({ ignoreDomainsByUrl: ['\\/jwplayer\\.js'] }), ['ads.invalid', 'cdn.invalid']);
  check('capture: ignoreDomainsByUrl with no match changes nothing',
    run({ ignoreDomainsByUrl: ['\\/nothing-here\\.js'] }),
    ['ads.invalid', 'cdn.invalid', 'player.invalid']);

  // ORDER: live, the root enters the dynamic ignore set the moment a matching
  // url is seen and then applies for the REST of the scan -- including to
  // requests already past. A recording holds every url up front, so the set is
  // built in a PRE-PASS; doing it inside the loop would make entry order decide
  // the result, which this check is here to catch.
  const ordered = [
    { host: 'late.invalid', url: 'https://late.invalid/rule.js', rootDomain: 'late.invalid', resourceType: 'script', blocked: false },
    { host: 'late.invalid', url: 'https://late.invalid/jwplayer.js', rootDomain: 'late.invalid', resourceType: 'script', blocked: false }
  ];
  const orderedOut = [...matchEntries(ordered, site, {
    pageUrl: 'https://page.invalid/', ignoreDomainsByUrl: ['\\/jwplayer\\.js']
  }).matchedDomains].sort();
  check('capture: ignoreDomainsByUrl applies even when the trigger comes LAST',
    orderedOut, []);

  // Drift canaries: both capture consumers must pass the keys, or the fix is
  // live in lib/har.js and dead everywhere that matters.
  const nwssSrc = fs.readFileSync(path.join(__dirname, '..', 'nwss.js'), 'utf8');
  const hrSrc = fs.readFileSync(path.join(__dirname, 'har-rules.js'), 'utf8');
  check('nwss.js --har passes blockDomainsByUrl to the matcher',
    /blockDomainsByUrl,\s*\n\s*ignoreDomainsByUrl/.test(nwssSrc), true);
  check('har-rules.js passes them too',
    /blockDomainsByUrl: blockByUrl/.test(hrSrc), true);
}

// ---- dig/whois confirmation on the capture path ---------------------------
//
// The live path withholds a domain until dig/whois confirms it
// (nwss.js: "if nettools validation is required ... NEVER add domains
// immediately"). The capture path never ran that check at all -- the handler
// is only built inside processUrl, which this branch returns long before --
// so `dig` was inert here and a capture emitted every candidate: strictly
// MORE rules than a scan of the same config, which reads as success.
//
// A fake dig on PATH keeps this hermetic. The question is which NAME gets
// dug, and a live resolver would answer differently tomorrow.
{
  const shimDir = path.join(dir, 'bin');
  fs.mkdirSync(shimDir, { recursive: true });
  const digLog = path.join(dir, 'dig-argv.log');
  // Answers the subdomain inside the operator's range and the registrable
  // root outside it. That asymmetry is the point: the handler digs the output
  // key first and only falls back to the subdomain it was HANDED, so a
  // confirmation here proves the real host reached it rather than the key.
  fs.writeFileSync(path.join(shimDir, 'dig'), [
    '#!/bin/sh',
    'echo "$@" >> ' + JSON.stringify(digLog),
    'name=""; for a in "$@"; do case "$a" in -*|+*|A|AAAA|@*) ;; *) name="$a";; esac; done',
    'case "$name" in cdn.*) ip=198.51.100.7 ;; *) ip=203.0.113.9 ;; esac',
    'echo ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1"',
    'echo ";; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0"',
    'echo ""',
    'echo ";; ANSWER SECTION:"',
    'printf "%s.\t300\tIN\tA\t%s\n" "$name" "$ip"'
  ].join('\n') + '\n', { mode: 0o755 });
  process.env.PATH = shimDir + path.delimiter + process.env.PATH;

  const digHar = F('dig.har');
  fs.writeFileSync(digHar, JSON.stringify({ log: { version: '1.2', creator: { name: 't', version: '1' },
    pages: [{ id: 'p1', startedDateTime: '2026-01-01T00:00:00.000Z', title: 'https://example.com/', pageTimings: {} }],
    entries: [{ pageref: 'p1', startedDateTime: '2026-01-01T00:00:01.000Z', time: 1,
      request: { method: 'GET', url: 'https://cdn.ad-loader.example/x.js', httpVersion: 'HTTP/2', cookies: [],
                 headers: [{ name: 'Sec-Fetch-Dest', value: 'script' }], queryString: [], headersSize: -1, bodySize: -1 },
      response: { status: 200, statusText: 'OK', httpVersion: 'HTTP/2', cookies: [], headers: [],
                  content: { size: 1, mimeType: 'application/javascript' }, redirectURL: '', headersSize: -1, bodySize: 1 },
      cache: {}, timings: { send: 0, wait: 1, receive: 0 } }] } }));

  const digCfg = (dig) => {
    const f = F(`dig-cfg-${String(dig).replace(/[^a-z0-9]/gi, '')}.json`);
    fs.writeFileSync(f, JSON.stringify({ sites: [{ url: 'https://example.com/', filterRegex: 'ad-loader', dig }] }));
    return f;
  };

  const okOut = run(['--custom-json', digCfg(['198.51.100.']), '--har', digHar]);
  check('a dig-confirmed capture domain is emitted',
    /\|\|ad-loader\.example\^/.test(okOut), true);

  const noOut = run(['--custom-json', digCfg(['203.0.113.0']), '--har', digHar]);
  check('a capture domain that fails dig is dropped',
    /\|\|ad-loader\.example\^/.test(noOut), false);

  // Without the hosts the matcher now carries, the handler would be handed the
  // output key as its subdomain and the recovery dig would repeat the root --
  // which this fake answers OUTSIDE the range, so the rule would vanish.
  // Defensive read: if the confirmation pass never runs, dig is never invoked
  // and this file does not exist. A throw here would abort the harness before
  // the remaining checks report -- loud, but it hides which checks failed.
  const dugNames = fs.existsSync(digLog) ? fs.readFileSync(digLog, 'utf8') : '';
  check('the real host, not just the output key, reaches dig',
    /cdn\.ad-loader\.example/.test(dugNames), true);

  // normalizeSiteConfig never ran on this branch, so the string form -- which
  // is what the live configs use -- stayed a string and every downstream
  // Array.isArray() gate disabled the feature silently.
  const strOut = run(['--custom-json', digCfg('203.0.113.0'), '--har', digHar]);
  check('a string dig value is honoured here as it is in a scan',
    /\|\|ad-loader\.example\^/.test(strOut), false);

  // The invariant the even_blocked checks above exist for, extended to the
  // confirmation pass. The two tools share one implementation
  // (lib/capture-confirm.js) precisely so this cannot drift: a second copy is
  // how they disagreed over even_blocked, and how extractDomainFromRule broke
  // once in each of its two homes.
  const hrRun = (cfg, extra = []) => {
    try {
      return execFileSync(process.execPath,
        [path.join(__dirname, 'har-rules.js'), digHar, '--config', cfg, '--site', '0', ...extra],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) { return (e.stdout || '') + (e.stderr || ''); }
  };
  const rulesOf = (out) => String(out).split('\n')
    .map(l => l.trim()).filter(l => l.startsWith('||')).sort().join(',');

  check('har-rules.js applies dig too (confirmed domain survives)',
    /\|\|ad-loader\.example\^/.test(hrRun(digCfg(['198.51.100.']))), true);
  check('har-rules.js applies dig too (unconfirmed domain is dropped)',
    /\|\|ad-loader\.example\^/.test(hrRun(digCfg(['203.0.113.0']))), false);
  check('har-rules.js and nwss --har agree with dig configured',
    rulesOf(hrRun(digCfg(['198.51.100.']))) === rulesOf(run(['--custom-json', digCfg(['198.51.100.']), '--har', digHar])), true);
  // Pins har-rules.js's own normalizeSiteConfig call: without it the string
  // form stays a string, Array.isArray() disables dig there, and the two
  // tools part company on exactly the shape the live configs use.
  check('har-rules.js and nwss --har agree on the string dig form',
    rulesOf(hrRun(digCfg('203.0.113.0'))) === rulesOf(run(['--custom-json', digCfg('203.0.113.0'), '--har', digHar])), true);
  check('har-rules.js and nwss --har agree when dig rejects',
    rulesOf(hrRun(digCfg(['203.0.113.0']))) === rulesOf(run(['--custom-json', digCfg(['203.0.113.0']), '--har', digHar])), true);

  // Resolver parity. dig otherwise reads /etc/resolv.conf, and a geo-split
  // host answers differently per resolver, so this decides verdicts rather
  // than formatting. nwss takes --dns (and .nwssconfig's `dns` is injected AS
  // that flag -- it is never a scan-config key), so har-rules takes the same
  // flag rather than inventing a config key nwss would ignore.
  const argvAfter = (fn) => { fs.writeFileSync(digLog, ''); fn(); return fs.readFileSync(digLog, 'utf8'); };
  const resCfg = digCfg(['198.51.100.']);
  check('nwss --har routes capture digs through --dns',
    /@9\.9\.9\.9/.test(argvAfter(() => run(['--custom-json', resCfg, '--har', digHar, '--dns', '9.9.9.9']))), true);
  // Cache parity is asserted from SOURCE on purpose. enableDiskCache() writes
  // .digcache at the repo root, so a behavioural check would clobber a real
  // 10k-entry cache on a developer's machine. Verified by hand instead:
  // har-rules --dns-cache digs once cold and zero times warm, and nwss --har
  // --dns-cache then reads what har-rules wrote.
  const hrSource = fs.readFileSync(path.join(__dirname, 'har-rules.js'), 'utf8');
  check('har-rules.js honours --dns-cache, the same flag a scan uses',
    /--dns-cache/.test(hrSource) && /enableDiskCache\(\)/.test(hrSource), true);
  check('har-rules.js routes them through the same --dns',
    /@9\.9\.9\.9/.test(argvAfter(() => hrRun(resCfg, ['--dns', '9.9.9.9']))), true);
}

// ---- the two tools must agree on a PER-SITE `blocked` entry ---------------
// The existing agreement checks cover even_blocked and a preserve-log HAR.
// Neither could see this: har-rules.js read the GLOBAL `blocked` only, while
// nwss.js --har merges global + per-site. They agreed for exactly as long as
// the key was matched against the hostname, because a regex-shaped entry was
// inert on both paths -- so the moment it started working in nwss, a per-site
// entry blocked there and not here. Measured at that point: 1 rule through
// nwss, 2 through har-rules, from one config and one capture.
{
  const pHar = F('parity-blocked.har');
  fs.writeFileSync(pHar, JSON.stringify({ log: {
    pages: [{ title: 'https://psite.invalid/' }],
    entries: [harEntry('https://a-third.invalid/a.js', 'script', 'application/javascript'),
              harEntry('https://b-third.invalid/b.js', 'script', 'application/javascript')] } }));
  const base = { url: 'https://psite.invalid/', filterRegex: ['^https://[ab]-third\\.invalid/'],
    firstParty: false, thirdParty: true };

  const bothTools = (name, cfgObj) => {
    const cfgFile = F(name + '.json');
    fs.writeFileSync(cfgFile, JSON.stringify(cfgObj));
    const out = F(name + '-out.txt');
    run(['--custom-json', cfgFile, '--har', pHar, '--site', '0', '--output', out, '--silent']);
    return { viaNwss: outLines(out).filter(l => l.startsWith('||')).sort(),
             viaHarRules: runHarRules(cfgFile, 0, pHar) };
  };

  // Per-site, which is the form that diverged.
  const perSite = bothTools('parity-persite',
    { sites: [Object.assign({}, base, { blocked: ['a-third\\.invalid'] })] });
  check('per-site `blocked` blocks through nwss --har',
    perSite.viaNwss, ['||b-third.invalid^']);
  check('...and har-rules.js agrees',
    perSite.viaHarRules, perSite.viaNwss);

  // Global, which already agreed -- asserted so the fix cannot trade one for
  // the other.
  const globalForm = bothTools('parity-global',
    { blocked: ['a-third\\.invalid'], sites: [base] });
  check('global `blocked` still blocks through both tools',
    globalForm.viaHarRules, globalForm.viaNwss);
  check('...and blocks the same host as the per-site form',
    globalForm.viaNwss, ['||b-third.invalid^']);

  // Both lists at once: nwss merges them, so har-rules must too.
  const both = bothTools('parity-both',
    { blocked: ['a-third\\.invalid'], sites: [Object.assign({}, base, { blocked: ['b-third\\.invalid'] })] });
  check('global + per-site `blocked` are merged, not one or the other',
    both.viaNwss, []);
  check('...and har-rules.js merges them the same way',
    both.viaHarRules, both.viaNwss);
}

// ---- a GLOBAL `blocked` given as a bare string -----------------------------
// Found by asking what the differential matrix could not see: it calls
// matchEntries directly, and this bug lives in the CALLER. The global list is
// destructured from the config raw -- normalizeSiteConfig only walks per-site
// config, which is why compilePatternList carries its own string guard -- so
// `blocked: "ads\.invalid"` reaches the capture branch as a STRING, and
// [...string] spreads it into twelve single characters. Harmless while they
// were matched as domain patterns; as regexes one of them is '.', which
// matches every url. Measured before the fix: 3 requests, all 3 skipped as
// blocked, ZERO rules, with nothing in the output saying why. Runs the real
// nwss because the defect is in how the branch merges two config values.
{
  const strHar = F('globalstr.har');
  fs.writeFileSync(strHar, JSON.stringify({ log: {
    pages: [{ title: 'https://strsite.invalid/' }],
    entries: [harEntry('https://third-a.invalid/a.js', 'script', 'application/javascript'),
              harEntry('https://third-b.invalid/b.js', 'script', 'application/javascript')] } }));
  const site = { url: 'https://strsite.invalid/', filterRegex: ['^https://third-[ab]\\.invalid/'],
    firstParty: false, thirdParty: true };

  const mk = (name, blocked) => {
    const f = F(name + '.json');
    fs.writeFileSync(f, JSON.stringify({ blocked, sites: [site] }));
    return f;
  };
  const rulesWith = cfgFile => {
    const out = F('strout-' + path.basename(cfgFile) + '.txt');
    run(['--har', strHar, '--custom-json', cfgFile, '-o', out]);
    return outLines(out).filter(l => !l.startsWith('!')).sort();
  };

  // A string that matches NOTHING must not block anything.
  check('global `blocked` as a string does not block everything',
    rulesWith(mk('gs-nomatch', 'nomatch\\.invalid')),
    ['||third-a.invalid^', '||third-b.invalid^']);
  // ...and the same string form must still work as ONE pattern, as it does live.
  check('global `blocked` as a string works as one pattern',
    rulesWith(mk('gs-match', 'third-a\\.invalid')), ['||third-b.invalid^']);
  // The array form is unchanged by any of this.
  check('global `blocked` as an array is unaffected',
    rulesWith(mk('gs-array', ['third-a\\.invalid'])), ['||third-b.invalid^']);
  // The banner counted the string's CHARACTERS: "blocked (global, 12)".
  const banner = run(['--har', strHar, '--custom-json', mk('gs-count', 'nomatch\\.invalid'),
    '-o', F('strout-count.txt')]);
  const m = banner.match(/blocked \(global, (\d+)\)/);
  check('...and the banner counts patterns, not characters', m && m[1], '1');
}

// ---- reading the HAR itself: the two failures that are the FORMAT's ---------
// A HAR is one JSON document, so unlike a net-log or a MOZ_LOG (which
// lib/linereader.js streams in 4MB chunks) it has to be held whole. Both
// consequences used to reach the user as somebody else's error text, with no
// hint that another capture format of the same page would have worked.
{
  const { parseHar, rootDomainForHost } = require('../lib/har');

  // A HAR is only valid once the save COMPLETES -- half a HAR is not a HAR,
  // where a net-log survives a killed browser and reports `truncated`.
  const whole = JSON.stringify({ log: { pages: [{ title: 'https://site.example/' }],
    entries: [harEntry('https://third.example/a.js', 'script', 'application/javascript')] } });
  const cut = F('cut.har');
  fs.writeFileSync(cut, whole.slice(0, whole.length - 30));
  let cutMsg = '';
  try { parseHar(cut); } catch (err) { cutMsg = err.message; }
  check('a half-written HAR is reported as unfinished, not as bad JSON',
    /ends mid-document/.test(cutMsg) && /net-log|MOZ_LOG/.test(cutMsg), true);
  check('...and the message names the file', cutMsg.includes(cut), true);

  // Malformed-but-complete JSON must NOT claim truncation -- that is the half
  // of the message the user can act on, so a wrong one is worse than none.
  const junk = F('junk.har');
  fs.writeFileSync(junk, '{"log": {"entries": [} }');
  let junkMsg = '';
  try { parseHar(junk); } catch (err) { junkMsg = err.message; }
  check('complete-but-invalid JSON is not blamed on truncation',
    /not valid JSON/.test(junkMsg) && !/ends mid-document/.test(junkMsg), true);

  // Over 512MiB (V8's max string length) a HAR cannot be read AT ALL, and
  // "Save All As HAR" includes response bodies, so it is reachable: 118MB for
  // 3000 requests measured, and 564MB fails. Driven by making readFileSync
  // raise the error V8 raises, because the alternative is a 512MB fixture.
  const realRead = fs.readFileSync;
  let bigMsg = '';
  try {
    fs.readFileSync = (...args) => {
      if (String(args[0]).endsWith('big.har')) {
        const err = new Error('Cannot create a string longer than 0x1fffffe8 characters');
        err.code = 'ERR_STRING_TOO_LONG';
        throw err;
      }
      return realRead(...args);
    };
    const big = F('big.har');
    fs.writeFileSync(big, whole);
    try { parseHar(big); } catch (err) { bigMsg = err.message; }
  } finally {
    fs.readFileSync = realRead;
  }
  check('an oversized HAR says so, and names a format that streams',
    /too large to read/.test(bigMsg) && /net-log|MOZ_LOG/.test(bigMsg) &&
    !/0x1fffffe8/.test(bigMsg), true);
  // The stub is restored in the finally above; prove the real path still works
  // rather than leaving a monkeypatched fs to the checks that follow.
  const okHar = F('ok.har');
  fs.writeFileSync(okHar, whole);
  check('a normal HAR still parses once the stub is gone', parseHar(okHar).entries.length, 1);

  // rootDomainForHost is memoized (psl.parse was 14.5ms of a 39ms parse on a
  // 3000-entry HAR over 60 hosts). A cache that returns one host's answer for
  // another would mis-attribute every rule, so the checks are about ISOLATION,
  // not speed.
  const probes = [['a.b.example.co.uk', 'example.co.uk'], ['example.com', 'example.com'],
    ['x.example.com', 'example.com'], ['192.0.2.1', '192.0.2.1'],
    ['2001:db8::1', '2001:db8::1'], ['localhost', 'localhost'],
    ['xn--xample-2of.com', 'xn--xample-2of.com'], ['', '']];
  const firstPass = probes.map(([h]) => rootDomainForHost(h));
  const secondPass = probes.map(([h]) => rootDomainForHost(h));
  check('memoized roots are correct', firstPass, probes.map(([, want]) => want));
  check('...and identical on a second call', secondPass, firstPass);
  // Interleaved, so a single-slot or last-write-wins cache cannot pass.
  const interleaved = [];
  for (let i = 0; i < 3; i++) for (const [h] of probes) interleaved.push(rootDomainForHost(h));
  check('...and do not leak between hosts when interleaved',
    interleaved.every((v, i) => v === firstPass[i % probes.length]), true);

  // ONE compiler for a config key's regex list, asserted from SOURCE. The
  // capture path grew its own reading of `blocked` only because the compiler
  // lived in nwss.js, which lib/har.js cannot require. A behavioural check
  // cannot see a second copy appear; this can.
  const harSrc2 = fs.readFileSync(path.join(__dirname, '..', 'lib', 'har.js'), 'utf8');
  const nwssSrc2 = fs.readFileSync(path.join(__dirname, '..', 'nwss.js'), 'utf8');
  check('both paths compile config regex lists through lib/pattern-list.js',
    /require\('\.\/pattern-list'\)/.test(harSrc2) &&
    /require\('\.\/lib\/pattern-list'\)/.test(nwssSrc2) &&
    !/function compilePatternList/.test(nwssSrc2) &&
    !/function compilePatternList/.test(harSrc2), true);
  // ...and `blocked` is tested against the URL there, not the hostname.
  check('lib/har.js tests `blocked` against the url, not the host',
    /blockedRes\.some\(r => r\.test\(e\.url\)\)/.test(harSrc2) &&
    !/blockedMatch\(e\.host\)/.test(harSrc2), true);

  // ONE derivation, asserted from SOURCE. nwss.js carried its own memoized
  // copy of rootDomainForHost -- verdict-identical, but the url-pinning bug
  // above existed in BOTH and was fixed in one, which is the drift this repo
  // keeps paying for (subDomains, output_regex, a wildcard ignoreDomains).
  // A behavioural check cannot see a second copy appear; this can.
  const nwssSrc = fs.readFileSync(path.join(__dirname, '..', 'nwss.js'), 'utf8');
  check('nwss.js imports rootDomainForHost rather than defining its own',
    /require\('\.\/lib\/har'\)/.test(nwssSrc) &&
    /rootDomainForHost/.test(nwssSrc) &&
    !/function rootDomainForHost/.test(nwssSrc), true);

  // ...and the cache must not PIN the urls its keys were cut from. Every
  // caller arrives via `new URL(someUrl).hostname`, which V8 keeps as a
  // SlicedString referencing its parent -- so an unflattened key holds the
  // whole url for as long as the cache lives, while the entries that url
  // belonged to are long gone. This is the trap lib/mozlog.js documents, and
  // caching is what newly exposed lib/har.js to it. Measured on the workload
  // in the child above: 79.6MB retained before flat(), 3.0MB after, against
  // ~1.1MB for the hostnames themselves. The budget sits far from both.
  if (!process.env.NWSS_HAR_MEMCHILD) {
    const res = require('child_process').spawnSync(
      process.execPath, ['--expose-gc', __filename, '--memcheck'],
      { encoding: 'utf8', env: { ...process.env, NWSS_HAR_MEMCHILD: '1' } });
    const retainedMb = parseFloat((res.stdout || '').trim());
    check(`the root cache does not pin parent urls (${isNaN(retainedMb) ? '?' : retainedMb.toFixed(1)}MB for 20000 hosts in 4KB urls)`,
      !isNaN(retainedMb) && retainedMb < 12, true);
  }
}

fs.rmSync(dir, { recursive: true, force: true });
console.log(`\n${pass} passed, ${fail} failed\n`);
process.exit(fail ? 1 : 0);
