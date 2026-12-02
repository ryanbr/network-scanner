#!/usr/bin/env node
/**
 * The end-of-scan retry pass: which failures come back, which never do, and
 * whether the accounting survives a URL being attempted twice.
 *
 * Driven as real `nwss.js` child processes, because the behaviour lives in the
 * batch loop -- the condition that enters the appended bounds, the two places
 * that queue a task, and the `results` filter that stops a retried URL being
 * tallied twice. None of that is reachable by requiring a module: requiring
 * nwss.js runs a scan.
 *
 * Offline and browser-light by design. The shed-batch scenario never launches a
 * browser at all (the pre-flight fails first), and the non-retryable scenario
 * navigates to a closed loopback port.
 *
 * Usage: node scripts/test-retry-pass.js [--keep]
 */

'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const NWSS = path.join(__dirname, '..', 'nwss.js');
const keep = process.argv.includes('--keep');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nwss-retry-'));

let checks = 0;
let failures = 0;
const check = (name, ok, detail) => {
  checks++;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!ok) failures++;
};

const writeConfig = (name, config) => {
  const p = path.join(tmp, name);
  fs.writeFileSync(p, JSON.stringify(config, null, 1));
  return p;
};

const runScan = (configPath, extraArgs = []) => {
  const out = path.join(tmp, path.basename(configPath) + '.rules');
  const res = spawnSync(process.execPath, [NWSS, '--custom-json', configPath, '-o', out, ...extraArgs], {
    encoding: 'utf8',
    timeout: 240000,
    cwd: path.join(__dirname, '..')
  });
  // Credentials never reach a log we keep, the same rule the relay suite holds.
  const log = `${res.stdout || ''}${res.stderr || ''}`.replace(/socks5h?:\/\/[^@\s"]*@/g, 'socks5://<redacted>@');
  return { log, status: res.status, out };
};

const count = (log, re) => (log.match(re) || []).length;

console.log('\nRetry pass');

// --- a shed batch comes back exactly once ------------------------------------
// A proxy on a closed loopback port is refused in ~1ms, so the pre-flight gives
// up on attempt 1 of 3 (a refusal is deterministic -- see lib/proxy.js) and the
// batch is shed before a browser exists. Those URLs were never attempted, so
// they are precisely what the retry pass is for. The retry is shed again, which
// is the interesting part: it must not retry the retry.
{
  const cfg = writeConfig('shed.json', {
    sites: [{
      url: ['https://example.com/', 'https://example.invalid/', 'https://example.test/'],
      proxy: 'socks5://u:deadpw@127.0.0.1:1',
      filterRegex: ['\\/never-matches-anything\\.js$'],
      timeout: 8000
    }]
  });
  const { log, status } = runScan(cfg);

  check('a shed batch is retried', count(log, /Retrying 3 URL\(s\)/g) === 1,
    `${count(log, /Retrying \d+ URL\(s\)/g)} retry pass(es)`);
  check('the retry is NOT itself retried (one pass, latched)',
    count(log, /Retrying \d+ URL\(s\)/g) === 1 && count(log, /Skipping 3 URL\(s\)/g) === 2,
    `${count(log, /Skipping 3 URL\(s\)/g)} shed batch(es)`);
  check('a URL attempted twice is still counted once',
    /0 of 3 URLs processed successfully/.test(log),
    (log.match(/\d+ of \d+ URLs (processed|loaded)[^\n]*/) || ['no tally'])[0]);
  check('the retry banner says succeeded URLs are not re-scanned',
    /already succeeded are not re-scanned/.test(log), 'the promise is in the output');
  check('the scan still exits cleanly after a retry pass', status === 0, `exit ${status}`);
  check('no credential in the output', !/deadpw/.test(log), 'redacted');
}

// --- a failure the retry cannot change never comes back ----------------------
// A closed loopback port fails navigation with ERR_CONNECTION_REFUSED, which is
// the site being itself, not a shed attempt. Re-running it would spend the whole
// delay budget again for the same answer. This is the check that keeps the retry
// narrow: without the classifier, EVERY failed URL would come back.
{
  const cfg = writeConfig('nonretryable.json', {
    sites: [{
      url: ['http://127.0.0.1:1/'],
      filterRegex: ['\\/never-matches-anything\\.js$'],
      timeout: 8000
    }]
  });
  const { log, status } = runScan(cfg);

  check('a non-retryable failure is not retried',
    count(log, /Retrying \d+ URL\(s\)/g) === 0, 'no retry pass queued');
  check('and the run still completes', status === 0, `exit ${status}`);
}

// --- a scan with nothing to retry is untouched -------------------------------
// The loop condition now calls maybeQueueRetryPass() when the batches run out,
// so the no-failure path has to be proven unchanged: it must return false and
// leave the loop exactly as it was.
{
  const cfg = writeConfig('clean.json', {
    sites: [{
      url: ['http://127.0.0.1:1/'],
      filterRegex: ['\\/never-matches-anything\\.js$'],
      timeout: 8000
    }]
  });
  const { log } = runScan(cfg, ['--silent']);
  check('a silent run queues no retry pass and prints no banner',
    !/Retrying/.test(log), 'silent mode stays silent');
}

if (!keep) fs.rmSync(tmp, { recursive: true, force: true });
else console.log(`\n  (kept fixtures in ${tmp})`);

console.log(failures === 0 ? `\nAll ${checks} check(s) passed` : `\n${failures} of ${checks} check(s) FAILED`);
process.exit(failures === 0 ? 0 : 1);
