#!/usr/bin/env node
/**
 * What makes two SOCKS5 upstreams the same relay.
 *
 * Chromium cannot authenticate to a SOCKS proxy, so an authenticated socks5
 * upstream is served by a local no-auth relay that does the upstream auth. The
 * relay is reused per upstream identity — and that identity used to be
 * host:port:username, leaving the PASSWORD out. Measured before the fix: the
 * same user with passAAA and passBBB both got relay port 40789, so the second
 * site's traffic authenticated as the first's credentials, silently. Two ways
 * that bites in practice: credentials rotated for some sites but not others, and
 * providers that encode a session token in the password with a constant
 * username, where per-site rotation collapses onto the first session.
 *
 * The password is hashed into the key rather than stored, and both stats and
 * the teardown debug line report a `display` field (host:port) instead of
 * stripping the key's last segment — once the hash was appended, stripping the
 * last segment removed the HASH and left the username. getRelayStats was moved
 * onto `display` at the time; closeAllRelays was not, and printed
 * `closed relay for <host>:<port>:<username>` under --debug until it was.
 *
 * No network: ensureRelay binds a local listener; the upstream is never dialled.
 */

const fs = require('fs');
const net = require('net');
const path = require('path');
const { parseProxyUrl, prepareSocksRelays, testProxy, getProxyInfo, getProxyIdentity, describeProxyFailureCause } = require('../lib/proxy');
const { ensureRelay, getRelayPort, getRelayStats, closeAllRelays, upstreamKey } = require('../lib/socks-relay');

let failures = 0;
let checks = 0;
const check = (name, ok, detail) => {
  checks++;
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ' — ' + detail : ''}`);
  if (!ok) failures++;
};

// A suite that stops EARLY must not read as green. An unref'd timer awaited by
// the code under test lets Node leave with code 0 the moment it is the only
// pending handle, so the run ends mid-await, prints no summary, and exits
// successfully -- which is exactly what a since-fixed version of the
// pre-flight retry pause did here. Nothing inside the async body can catch
// that, because the body never resumes; only an exit hook can.
let finished = false;
process.on('exit', (code) => {
  if (!finished && code === 0) {
    console.log('\nFAIL  the suite exited before finishing — a pending await never resumed (unref\'d timer in the code under test?)');
    process.exitCode = 1;
  }
});

(async () => {
  const same = parseProxyUrl('socks5://user1:passAAA@10.0.0.9:1080');
  const otherPass = parseProxyUrl('socks5://user1:passBBB@10.0.0.9:1080');
  const otherUser = parseProxyUrl('socks5://user2:passAAA@10.0.0.9:1080');
  const dupe = parseProxyUrl('socks5://user1:passAAA@10.0.0.9:1080');

  try {
    for (const u of [same, otherPass, otherUser, dupe]) await ensureRelay(u, false);

    const pSame = getRelayPort(same);
    const pOtherPass = getRelayPort(otherPass);
    const pOtherUser = getRelayPort(otherUser);
    const pDupe = getRelayPort(dupe);

    check('a different password gets its own relay',
      pSame && pOtherPass && pSame !== pOtherPass,
      `passAAA -> ${pSame}, passBBB -> ${pOtherPass}`);
    check('a different username still gets its own relay',
      pOtherUser && pOtherUser !== pSame && pOtherUser !== pOtherPass,
      `user2 -> ${pOtherUser}`);
    check('identical credentials still share one relay (dedup intact)',
      pDupe === pSame, `${pDupe} vs ${pSame}`);
    check('the identity function agrees with the reuse behaviour',
      upstreamKey(same) === upstreamKey(dupe) && upstreamKey(same) !== upstreamKey(otherPass));

    // Neither credential may appear in the key, nor in what stats report.
    const key = upstreamKey(same);
    check('the key holds no cleartext credential',
      !key.includes('passAAA'), JSON.stringify(key));
    const stats = getRelayStats();
    const leaky = stats.filter(s => /passAAA|passBBB|user1|user2/.test(JSON.stringify(s)));
    check('stats leak neither password nor username', leaky.length === 0,
      leaky.length ? JSON.stringify(leaky[0]) : `${stats.length} relay(s), e.g. ${JSON.stringify(stats[0] && stats[0].key)}`);
    // prepareSocksRelays is the production entry point and dedupes on the same
    // identity. Checked explicitly because it is the path that breaks when the
    // two disagree: while the relay key and proxy.js's copy were briefly out of
    // step during this fix, this threw `upstreamKey is not a function` at scan
    // startup, where the checks above still passed.
    await closeAllRelays(false);
    const prepared = await prepareSocksRelays([
      { proxy: 'socks5://u:p1@10.0.0.9:1080' },
      { proxy: 'socks5://u:p2@10.0.0.9:1080' },   // same user, different password
      { proxy: 'socks5://u:p1@10.0.0.9:1080' },   // exact duplicate
      { proxy: 'socks5://10.0.0.9:1080' },        // no auth: needs no relay
      { proxy: 'http://u:p@10.0.0.9:8080' }       // http auth is native, no relay
    ], false);
    check('prepareSocksRelays starts one relay per distinct credential set',
      prepared === 2, `${prepared} relay(s) started (2 = the two distinct passwords)`);
  } finally {
    await closeAllRelays(false);
  }

  // The teardown line is the only debug output that names a relay's identity,
  // and it was the one output path these checks never ran: every closeAllRelays
  // here passes forceDebug=false, so the leak sat behind a flag the suite did
  // not set while the checks above asserted the key and stats were clean.
  {
    await closeAllRelays(false);
    await ensureRelay(parseProxyUrl('socks5://user1:passAAA@10.0.0.9:1080'), false);
    const logged = [];
    const realLog = console.log;
    console.log = (...a) => logged.push(a.join(' ').replace(/\x1b\[[0-9;]*m/g, ''));
    try {
      await closeAllRelays(true);
    } finally {
      console.log = realLog;
    }
    const closeLines = logged.filter(l => /closed relay for/.test(l));
    check('teardown debug reports the relay it closed', closeLines.length === 1,
      `${closeLines.length} line(s)`);
    check('teardown debug leaks neither username nor password',
      !/user1|passAAA/.test(closeLines.join('\n')), JSON.stringify(closeLines[0]));
    check('teardown debug still identifies the upstream by host:port',
      /closed relay for 10\.0\.0\.9:1080(\s|$)/.test(closeLines[0] || ''),
      JSON.stringify(closeLines[0]));

    // Two relays the password-keying exists to separate: same host:port, so
    // `display` is identical for both. Moving teardown onto `display` to stop
    // the username leak removed the only thing that had varied between such
    // lines, so the local port now carries it -- unique per relay, nothing
    // sensitive, and the same value ensureRelay announced at startup.
    await closeAllRelays(false);
    const rotA = parseProxyUrl('socks5://acct:tokenA@10.0.0.9:1080');
    const rotB = parseProxyUrl('socks5://acct:tokenB@10.0.0.9:1080');  // same user, rotated token
    const rotPorts = [await ensureRelay(rotA, false), await ensureRelay(rotB, false)];
    const logged2 = [];
    console.log = (...a) => logged2.push(a.join(' ').replace(/\x1b\[[0-9;]*m/g, ''));
    try {
      await closeAllRelays(true);
    } finally {
      console.log = realLog;
    }
    const lines2 = logged2.filter(l => /closed relay for/.test(l));
    check('two relays on one upstream get distinguishable teardown lines',
      lines2.length === 2 && lines2[0] !== lines2[1], JSON.stringify(lines2));
    check('each teardown line carries the local port ensureRelay announced',
      rotPorts.length === 2 && rotPorts[0] !== rotPorts[1] &&
      rotPorts.every(p => lines2.some(l => l.includes(`127.0.0.1:${p}`))),
      `${JSON.stringify(rotPorts)} vs ${JSON.stringify(lines2)}`);
    check('the distinguishing field is still not a credential',
      !/acct|tokenA|tokenB/.test(lines2.join('\n')), JSON.stringify(lines2));
  }

  // Relays drain CONCURRENTLY, not one after another. Three relays each
  // holding a client that connects and never sends its SOCKS5 greeting force
  // the DRAIN_TIMEOUT_MS path on all three at once: concurrently that is ~1x
  // the budget, sequentially ~3x. Timed rather than asserted from the source
  // because the defect was wall-clock on a path that runs from nwss's SIGINT
  // handler, where the budget x N relays is the whole problem. The lower
  // bound is load-bearing: without it the check would pass vacuously if the
  // clients failed to stall and every server closed instantly.
  //
  // DRAIN_TIMEOUT_MS is module-private, so the budget is read from the
  // shipped source and the bounds expressed as multiples of it -- the same
  // approach test-flowproxy-budget.js takes to PER_URL_TIMEOUT_MS. Re-typed
  // millisecond bounds would misreport the moment the constant is tuned:
  // raise it past the hardcoded ceiling and a correctly concurrent teardown
  // goes red for a reason that has nothing to do with concurrency.
  {
    await closeAllRelays(false);
    const relaySrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'socks-relay.js'), 'utf8');
    const drainMatch = relaySrc.match(/const DRAIN_TIMEOUT_MS = (\d+);/);
    const budget = drainMatch ? parseInt(drainMatch[1], 10) : NaN;
    // Checked separately so a regex that stops matching reports itself,
    // rather than leaving the timing check to fail on NaN comparisons.
    check('the drain budget is readable from the shipped module source',
      Number.isInteger(budget) && budget > 0, `DRAIN_TIMEOUT_MS = ${budget}`);
    // The stalled clients are what hold a server open, and the handshake
    // watchdog destroys them at HANDSHAKE_TIMEOUT_MS -- which caps how slow a
    // SEQUENTIAL teardown can look, independently of the drain budget.
    // Measured while mutation-testing at a tuned budget of 5000: three relays
    // sequentially took 10003ms, not 15000, because the watchdog got there
    // first. Past roughly that point the cap falls below this check's own
    // ceiling and the check stops discriminating -- so assert the headroom
    // rather than let it quietly become decoration.
    const hsMatch = relaySrc.match(/const HANDSHAKE_TIMEOUT_MS = (\d+);/);
    const handshake = hsMatch ? parseInt(hsMatch[1], 10) : NaN;
    check('the drain check still discriminates at the shipped constants',
      Math.min(3 * budget, handshake) > 2 * budget,
      `sequential ${3 * budget}ms capped by watchdog ${handshake}ms, ceiling ${2 * budget}ms`);
    const drainPorts = [];
    for (let i = 0; i < 3; i++) {
      drainPorts.push(await ensureRelay(parseProxyUrl(`socks5://u:drain${i}@10.0.0.9:1080`), false));
    }
    const stalled = [];
    await Promise.all(drainPorts.map(port => new Promise((resolve) => {
      const c = net.connect(port, '127.0.0.1', () => resolve());   // connect, send nothing
      c.on('error', () => resolve());
      stalled.push(c);
    })));
    const t0 = Date.now();
    await closeAllRelays(false);
    const elapsed = Date.now() - t0;
    for (const c of stalled) { try { c.destroy(); } catch (_) {} }
    // Concurrent is ~1x the budget, sequential ~3x for three relays, so a
    // 2x ceiling discriminates at any value of the constant.
    check('three stalled relays drain concurrently, not one after another',
      elapsed >= budget * 0.75 && elapsed < budget * 2,
      `${elapsed}ms vs budget ${budget}ms (concurrent ~1x, sequential ~3x)`);
  }

  // A high relay count is a consequence of keying on credentials: a provider that
  // rotates a session token in the PASSWORD gets one loopback listener per site.
  // That is correct, but each costs an fd competing with Chrome's, so it warns
  // once past a threshold. Checked here because the warning is the only signal a
  // user gets before hitting an fd limit (tight on macOS: 256 by default).
  {
    await closeAllRelays(false);                       // resets the one-shot
    const warned = [];
    const realWarn = console.warn;
    console.warn = (...a) => warned.push(a.join(' ').replace(/\x1b\[[0-9;]*m/g, ''));
    try {
      for (let i = 0; i < 63; i++) await ensureRelay(parseProxyUrl(`socks5://u:p${i}@10.0.0.9:1080`), false);
      const quietAt63 = warned.filter(w => /relays are open/.test(w)).length;
      await ensureRelay(parseProxyUrl('socks5://u:p63@10.0.0.9:1080'), false);   // 64th
      const atThreshold = warned.filter(w => /relays are open/.test(w)).length;
      for (let i = 64; i < 70; i++) await ensureRelay(parseProxyUrl(`socks5://u:p${i}@10.0.0.9:1080`), false);
      const afterMore = warned.filter(w => /relays are open/.test(w)).length;
      check('no relay-count warning below the threshold', quietAt63 === 0, `${quietAt63} warning(s) at 63 relays`);
      check('one warning when the threshold is reached', atThreshold === 1, `${atThreshold} warning(s) at 64 relays`);
      check('the warning does not repeat per relay', afterMore === 1, `${afterMore} warning(s) at 70 relays`);

      // The one-shot resets with the relays it described, so a second phase is
      // judged on its own count. nwss only tears relays down at shutdown, so
      // this is for a library caller running several phases in one process --
      // covered rather than annotated, so the reset line is not decorative.
      await closeAllRelays(false);
      const beforeSecondPhase = warned.filter(w => /relays are open/.test(w)).length;
      for (let i = 0; i < 64; i++) await ensureRelay(parseProxyUrl(`socks5://v:q${i}@10.0.0.9:1080`), false);
      const secondPhase = warned.filter(w => /relays are open/.test(w)).length;
      check('a rebuilt set of relays warns again', secondPhase === beforeSecondPhase + 1,
        `${beforeSecondPhase} before, ${secondPhase} after a fresh 64`);
    } finally {
      console.warn = realWarn;
      await closeAllRelays(false);
    }
  }

  // An authenticated socks5 upstream is only usable THROUGH its relay -- Chromium
  // cannot do RFC 1929 itself -- so a missing relay is a broken configuration no
  // matter how healthy the upstream is. testProxy() is the scan's pre-flight, and
  // it only TCP-connected to the upstream: with no relay it answered `reachable`,
  // nwss launched Chromium against the bare upstream with the credentials
  // stripped, and the batch failed one URL at a time with no line saying why.
  // Measured before the fix on a dead relay: `Proxy reachable (1ms)` followed by
  // `ERR_CONNECTION_RESET`. A live local listener stands in for the upstream so
  // `reachable` stays the honest answer in every case that does not need a relay
  // -- without those, a guard that simply failed all socks5 would pass too.
  {
    await closeAllRelays(false);
    const upstream = await new Promise(res => {
      const srv = net.createServer(c => c.destroy());   // open port, not a socks server
      srv.listen(0, '127.0.0.1', () => res({ srv, port: srv.address().port }));
    });
    try {
      const authCfg = { proxy: `socks5://u:p@127.0.0.1:${upstream.port}` };

      const noRelay = await testProxy(authCfg, 2000);
      check('an authenticated socks5 proxy with no relay is reported unreachable',
        noRelay.reachable === false, JSON.stringify(noRelay.error));
      // The reason has to point at the relay. Reporting it as a dead proxy would
      // send the reader to check the upstream, which is fine, and leave the real
      // cause -- relay startup failed, e.g. fd exhaustion -- undiagnosed.
      check('the reason names the missing relay rather than a dead upstream',
        /relay/i.test(noRelay.error || '') && !/ECONNREFUSED|timeout/i.test(noRelay.error || ''),
        noRelay.error);

      const anon = await testProxy({ proxy: `socks5://127.0.0.1:${upstream.port}` }, 2000);
      check('an anonymous socks5 proxy is still only TCP-tested',
        anon.reachable === true, `reachable in ${anon.latencyMs}ms`);
      const httpAuth = await testProxy({ proxy: `http://u:p@127.0.0.1:${upstream.port}` }, 2000);
      check('an authenticated http proxy is untouched by the guard (page.authenticate handles it)',
        httpAuth.reachable === true, `reachable in ${httpAuth.latencyMs}ms`);

      await prepareSocksRelays([authCfg], false);
      const withRelay = await testProxy(authCfg, 2000);
      check('with the relay up, the pre-flight tests the real upstream again',
        withRelay.reachable === true, `reachable in ${withRelay.latencyMs}ms`);

      // The guard runs before the TCP connect, so it must not swallow the
      // diagnosis when the upstream itself is the problem.
      const deadCfg = { proxy: 'socks5://u:p@127.0.0.1:1' };
      await prepareSocksRelays([deadCfg], false);
      const dead = await testProxy(deadCfg, 2000);
      check('a relayed upstream that is genuinely down still reports its own error',
        dead.reachable === false && /ECONNREFUSED|timeout/i.test(dead.error || ''), dead.error);

      // The per-relay error counter is the only input to the end-of-run SOCKS5
      // summary in nwss.js, which replaced getRelayStats having no production
      // caller at all. It is written on each failed upstream tunnel open and read
      // nowhere else, so if it stopped counting the summary would go quiet with
      // nothing failing. Driven with a real SOCKS5 handshake into the relay whose
      // upstream accepts and immediately closes.
      const relayPort = getRelayPort(parseProxyUrl(authCfg.proxy));
      await new Promise(res => {
        const c = net.connect(relayPort, '127.0.0.1', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
        let step = 0;
        c.on('data', () => {
          if (step++ === 0) {
            const host = Buffer.from('example.invalid');
            c.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, host.length]), host, Buffer.from([0x01, 0xBB])]));
          } else { c.destroy(); res(); }
        });
        c.on('error', () => res());
        setTimeout(res, 5000).unref();
      });
      const stat = getRelayStats().find(r => r.port === relayPort);
      check('a failed upstream tunnel open is counted, which is what the summary reports',
        !!stat && stat.errors >= 1,
        stat ? `${stat.errors} error(s) on 127.0.0.1:${stat.port}` : 'relay not in stats');
      // The two counters must not pool: a dial failure is the upstream's doing,
      // a queue timeout is our own cap, and the summary gives opposite advice
      // for each. Pooled, a run that was 107-to-1 local advised checking the
      // provider's quota. Only the dial direction is checked here -- forcing a
      // queue timeout means waiting out TUNNEL_QUEUE_TIMEOUT_MS, which is not
      // worth 20s of suite time; that direction was measured live instead (78
      // queue timeouts, 1 dial failure, reported as separate lines).
      check('a dial failure is not counted as a queue timeout',
        !!stat && stat.queueTimeouts === 0,
        stat ? `errors ${stat.errors}, queueTimeouts ${stat.queueTimeouts}` : 'relay not in stats');
    } finally {
      upstream.srv.close();
      await closeAllRelays(false);
    }
  }

  // Which browser a task runs on is decided one layer above the relays, by
  // grouping tasks on a proxy key -- and that key was getProxyInfo(), a DISPLAY
  // string that renders credentials as a literal '[redacted]@'. Two sites
  // differing only in password therefore shared a key, shared a batch, and the
  // second's traffic went through the first's relay under the first's
  // credentials: the exact defect the relay keying above prevents, reintroduced
  // where the relay could not see it. Measured before the fix with an upstream
  // that accepts only one of the two passwords: one relay port, zero rejected
  // authentications, both urls loaded. After: two relay ports and the wrong
  // password is actually presented and rejected.
  {
    const cfgA = { proxy: 'socks5://user1:passAAA@10.0.0.9:1080' };
    const cfgB = { proxy: 'socks5://user1:passBBB@10.0.0.9:1080' };
    const idA = getProxyIdentity(cfgA);
    const idB = getProxyIdentity(cfgB);

    check('the grouping identity separates two upstreams differing only by password',
      idA !== idB, `${idA} vs ${idB}`);
    // The whole point: the display form CANNOT separate them, which is why
    // grouping must not use it. If this ever stops holding, the check above
    // would pass for the wrong reason.
    check('the display form still collapses them (why a separate identity exists)',
      getProxyInfo(cfgA) === getProxyInfo(cfgB), getProxyInfo(cfgA));
    check('identical proxy config gives an identical identity',
      getProxyIdentity({ proxy: 'socks5://user1:passAAA@10.0.0.9:1080' }) === idA, idA);
    check('the identity holds no cleartext password',
      !idA.includes('passAAA') && !idB.includes('passBBB'), `${idA}`);
    // The protocol is part of the launch arg, so it has to be part of the
    // identity -- socks4 and socks5 to one host:port are different browsers.
    check('protocol is part of the identity',
      getProxyIdentity({ proxy: 'socks4://user1:passAAA@10.0.0.9:1080' }) !== idA,
      getProxyIdentity({ proxy: 'socks4://user1:passAAA@10.0.0.9:1080' }));
    check('a site with no proxy gets the empty (direct) identity',
      getProxyIdentity({}) === '' && getProxyIdentity({ proxy: '' }) === '', 'both empty');
    // Unparseable proxies all group together, but NOT with the direct sites:
    // getProxyArgs returns [] for them, so they share a browser configuration,
    // while staying distinct so the invalid-URL warn still fires per batch.
    check('an unparseable proxy groups separately from direct',
      getProxyIdentity({ proxy: 'ftp://nope:0' }) === 'invalid', 'invalid');
  }

  // The concurrent-tunnel gate (`proxy_max_tunnels`). Providers cap concurrent
  // tunnels per account and shed rather than refuse past the cap -- measured
  // against a live one: 150 simultaneous opens gave 100 granted, 40 closed
  // mid-handshake, 10 replies with an out-of-RFC REP byte, and a shed main
  // document loses the whole page. Driven through a stub upstream that speaks
  // just enough SOCKS5 to grant, holds the socket open, and records the high
  // water mark of simultaneous connections -- the number the gate exists to
  // bound. The unlimited case is checked too, since a gate that capped by
  // accident when nobody asked would be the worse bug.
  {
    await closeAllRelays(false);

    const stubUpstream = () => {
      const state = { live: 0, peak: 0, served: 0 };
      const srv = net.createServer((c) => {
        state.live++; state.served++;
        state.peak = Math.max(state.peak, state.live);
        c.on('close', () => { state.live--; });
        c.on('error', () => {});
        let step = 0;
        c.on('data', () => {
          // greeting -> "no auth"; request -> granted, then hold the socket.
          if (step++ === 0) c.write(Buffer.from([0x05, 0x00]));
          else c.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
        });
      });
      return new Promise((res) => srv.listen(0, '127.0.0.1', () => res({ srv, state, port: srv.address().port })));
    };

    // One local client: SOCKS5 greeting + CONNECT through the relay, held open.
    const openTunnel = (relayPort) => new Promise((res) => {
      const c = net.connect(relayPort, '127.0.0.1', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
      let step = 0;
      c.on('error', () => res(c));
      c.on('data', () => {
        if (step++ === 0) {
          const h = Buffer.from('held.invalid');
          c.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, h.length]), h, Buffer.from([0x01, 0xBB])]));
        } else { res(c); }
      });
      setTimeout(() => res(c), 5000).unref();
    });

    const drive = async (maxTunnels, clients) => {
      const up = await stubUpstream();
      const upstream = parseProxyUrl(`socks5://u:gate${maxTunnels}@127.0.0.1:${up.port}`);
      const relayPort = await ensureRelay(upstream, false, maxTunnels);
      const socks = await Promise.all(Array.from({ length: clients }, () => openTunnel(relayPort)));
      // Let any queued opens that COULD proceed do so before reading the peak.
      await new Promise((r) => setTimeout(r, 300));
      const peak = up.state.peak;
      const served = up.state.served;
      // Release ONLY the clients that hold slots. Destroying all of them would
      // also kill the queued ones, whose handlers then correctly abort instead
      // of dialling -- which looks like the queue failing to drain.
      const holders = maxTunnels > 0 ? socks.slice(0, maxTunnels) : socks;
      for (const c of holders) { try { c.destroy(); } catch (_) {} }
      await new Promise((r) => setTimeout(r, 500));
      const afterRelease = up.state.served;
      for (const c of socks) { try { c.destroy(); } catch (_) {} }
      await closeAllRelays(false);
      up.srv.close();
      return { peak, served, afterRelease };
    };

    const gated = await drive(2, 5);
    check('the gate holds concurrent upstream tunnels at the cap',
      gated.peak === 2, `peak ${gated.peak} simultaneous at a cap of 2 (5 clients)`);
    check('queued opens are not dropped -- they proceed as slots free',
      gated.afterRelease > gated.served,
      `${gated.served} tunnels opened while held, ${gated.afterRelease} after release`);

    const ungated = await drive(0, 5);
    check('without proxy_max_tunnels nothing is capped (default unchanged)',
      ungated.peak === 5, `peak ${ungated.peak} simultaneous of 5 clients`);
  }

  // Every siteConfig key has to be registered with the validator, or
  // normalizeSiteConfig -- which runs on EVERY scan, not just under
  // --validate-config -- reports it as a typo and states that the "value will
  // be ignored at runtime". Measured after proxy_max_tunnels shipped
  // unregistered: each gated run printed
  // `unknown siteConfig key 'proxy_max_tunnels' - did you mean 'proxy'?` while
  // the gate was demonstrably working, which is advice to delete a setting that
  // works. Checked against the shipped source rather than an export, the way
  // the drain budget above is read, because the set is module-private.
  {
    const validatorSrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'validate_rules.js'), 'utf8');
    const setBody = validatorSrc.slice(validatorSrc.indexOf('KNOWN_SITE_CONFIG_KEYS'));
    const registered = setBody.slice(0, setBody.indexOf(']);'));
    for (const key of ['proxy_max_tunnels']) {
      check(`${key} is registered with the siteConfig validator`,
        new RegExp(`'${key}'`).test(registered), 'present in KNOWN_SITE_CONFIG_KEYS');
    }
  }

  // --- failure ATTRIBUTION, without --debug ---------------------------------
  // A queue timeout and a failed upstream dial both answer the relay's client
  // with SOCKS reply 0x05, so Chromium renders them identically as
  // ERR_SOCKS_CONNECTION_FAILED. The counters above feed the end-of-run
  // summary, but a run losing pages needs the cause WHILE it runs, and
  // production runs do not pass --debug. Measured on a real admiral pass: 172
  // of 173 shed opens were the local cap, while the error line asked whether
  // the proxy was running.
  {
    const warnLines = [];
    const origWarn = console.warn;
    console.warn = (...a) => warnLines.push(a.join(' '));

    const deadCfg = { proxy: 'socks5://u:attrib-pw@127.0.0.1:1' };
    let relayPort;
    try {
      await prepareSocksRelays([deadCfg], false);
      relayPort = getRelayPort(parseProxyUrl(deadCfg.proxy));
      // Two clients, so a per-request warn would speak twice.
      for (let i = 0; i < 2; i++) {
        await new Promise(res => {
          const c = net.connect(relayPort, '127.0.0.1', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
          let step = 0;
          c.on('data', () => {
            if (step++ === 0) {
              const host = Buffer.from('example.invalid');
              c.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, host.length]), host, Buffer.from([0x01, 0xBB])]));
            } else { c.destroy(); res(); }
          });
          c.on('error', () => res());
          setTimeout(res, 5000).unref();
        });
      }
    } finally {
      console.warn = origWarn;
    }

    const dialWarns = warnLines.filter(l => /UPSTREAM tunnel open failed/.test(l));
    check('a failed upstream dial says so WITHOUT --debug',
      dialWarns.length === 1, `${dialWarns.length} warning(s) from 2 failed opens`);
    check('the attribution warning does not repeat per request',
      warnLines.filter(l => /tunnel open failed/.test(l)).length === 1,
      `${warnLines.length} warn line(s) in total`);
    check('the attribution warning leaks no credential',
      !warnLines.some(l => /attrib-pw/.test(l)), 'no password in any warn line');

    const stat = getRelayStats().find(r => r.port === relayPort);
    check('getRelayStats reports LIVE occupancy, not just cumulative counts',
      stat && typeof stat.openTunnels === 'number' && typeof stat.queueDepth === 'number',
      stat ? `openTunnels=${stat.openTunnels} queueDepth=${stat.queueDepth} errors=${stat.errors}` : 'no stat');
    await closeAllRelays(false);
  }

  // The queue-timeout twin of the check above cannot be DRIVEN here: the wait
  // is TUNNEL_QUEUE_TIMEOUT_MS (20s) by design, and this suite runs in ~1s.
  // Pinned against the shipped source instead, the way the drain budget and the
  // validator registration are, so deleting the non-debug branch fails a check
  // rather than silently restoring the version that said nothing.
  {
    const relaySrc = fs.readFileSync(path.join(__dirname, '..', 'lib', 'socks-relay.js'), 'utf8');
    check('the queue-timeout path reports its cause without --debug too',
      /reported\.queue/.test(relaySrc) && /LOCAL proxy_max_tunnels queue/.test(relaySrc),
      'non-debug branch present, gated on a once-per-relay flag');
    check('both causes are latched per relay, so neither can spam a run',
      /reported:\s*\{\s*queue:\s*false,\s*dial:\s*false\s*\}/.test(relaySrc),
      'reported flags initialised on the relay entry');
  }

  // --- failure attribution: live occupancy outranks the run's totals --------
  // The numbers below are the real ones from the admiral pass that exposed
  // this: the run's totals stood at 37 upstream failures against 16 local
  // sheds, so a totals-only verdict said "check the UPSTREAM" -- while the
  // page being reported had just lost its MAIN DOCUMENT to the local queue at
  // 80/80 tunnels in use with 9 still waiting. Pure function, synthetic stats,
  // no sockets.
  {
    const saturatedNow = [{
      key: '203.0.113.9:1080', port: 40001, activeConnections: 80,
      errors: 37, queueTimeouts: 16, maxTunnels: 80, openTunnels: 80, queueDepth: 9
    }];
    const verdict = describeProxyFailureCause(saturatedNow);
    check('a FULL pool with a queue is blamed locally, whatever the totals say',
      /LOCAL cap first/.test(verdict) && /pool is FULL/.test(verdict),
      verdict.slice(0, 120));
    check('the local verdict shows the occupancy it was decided from',
      /80\/80, 9 queued/.test(verdict), 'gauge carried into the advice');

    // Same totals, pool NOT saturated: nothing points at the gate, so the
    // cumulative comparison is all there is and the upstream leads.
    const idleNow = [{ ...saturatedNow[0], openTunnels: 3, queueDepth: 0 }];
    check('with slots free, an upstream-dominant run still points upstream',
      /UPSTREAM first/.test(describeProxyFailureCause(idleNow)),
      describeProxyFailureCause(idleNow).slice(0, 90));

    // Local-dominant totals with slots free: the gate is still the better bet.
    const localHeavy = [{ ...saturatedNow[0], errors: 1, queueTimeouts: 172, openTunnels: 2, queueDepth: 0 }];
    check('a local-dominant run points at the cap even with slots free now',
      /LOCAL cap first/.test(describeProxyFailureCause(localHeavy)),
      '172 local vs 1 upstream');

    check('with no relay at all the advice falls back to the generic form',
      /is the proxy running/.test(describeProxyFailureCause([])),
      'an unauthenticated proxy has no relay, so none of this applies');
    check('the advice never carries a credential',
      !/attrib-pw|passAAA/.test(describeProxyFailureCause(saturatedNow)),
      'gauge is built from the redacted display key');
  }

  // --- the pre-flight retry -------------------------------------------------
  // testProxy's answer decides the fate of a whole BATCH, so one sample of a
  // flaky upstream used to shed every URL in it. Measured: one stalled connect
  // lost 9 URLs in 6 seconds on an upstream dialling in 0.20s either side of
  // it. Retried for a stall; NOT retried for a refusal, which would only pay
  // 3x the timeout to re-learn the same answer. 192.0.2.1 is RFC 5737
  // TEST-NET-1, which blackholes the SYN -- the only way to get a real
  // connect timeout without a stub that can stall on demand.
  {
    const SHORT = 250;
    const blackholed = { proxy: `socks5://192.0.2.1:1080` };

    const t1 = Date.now();
    const once = await testProxy(blackholed, SHORT);
    const onceMs = Date.now() - t1;
    check('the default is still ONE dial (callers that want no retry are unchanged)',
      once.reachable === false && onceMs < SHORT * 2,
      `${onceMs}ms for a ${SHORT}ms limit — ${once.error}`);

    const t2 = Date.now();
    const thrice = await testProxy(blackholed, SHORT, 3);
    const thriceMs = Date.now() - t2;
    check('a STALLED pre-flight is retried before the batch is shed',
      thrice.reachable === false && thriceMs >= SHORT * 3,
      `${thriceMs}ms across 3 attempts of ${SHORT}ms`);
    check('the error names which attempt it was, so a log shows the retry happened',
      /attempt 3\/3/.test(thrice.error || ''), thrice.error);
    check('a stall is classified transient (what drives the retry)',
      thrice.transient === true, `transient=${thrice.transient}`);

    // Port 1 on loopback refuses immediately: deterministic, so asking again
    // cannot change it.
    const refused = { proxy: 'socks5://127.0.0.1:1' };
    const t3 = Date.now();
    const notRetried = await testProxy(refused, 2000, 3);
    const refusedMs = Date.now() - t3;
    // The ATTEMPT NUMBER is the discriminating signal, not the clock: a refusal
    // comes back in ~1ms, so three of them plus two pauses still fit inside a
    // loose timing bound -- a first version of this check bounded only the
    // elapsed time and passed happily with the transient gate removed.
    check('a REFUSED pre-flight is not retried -- the answer cannot change',
      notRetried.reachable === false && notRetried.transient === false &&
      /attempt 1\/3/.test(notRetried.error || '') && refusedMs < 400,
      `${refusedMs}ms, transient=${notRetried.transient} — ${notRetried.error}`);
    check('nwss wires the retry into the per-batch pre-flight',
      /testProxy\(currentBatch\[0\]\.config,\s*5000,\s*PROXY_PREFLIGHT_ATTEMPTS\)/
        .test(fs.readFileSync(path.join(__dirname, '..', 'nwss.js'), 'utf8')),
      'the scan passes PROXY_PREFLIGHT_ATTEMPTS, not a bare timeout');
  }

  finished = true;
  console.log(failures === 0 ? `\nAll ${checks} check(s) passed` : `\n${failures} of ${checks} check(s) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.error('harness error:', e); process.exit(2); });
