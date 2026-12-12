/**
 * opencode-unlimited — local proxy for opencode.ai with rotating egress IPs
 * ------------------------------------------------------------------------
 * PROVENANCE (read this before assuming anything):
 *   - The proxy core is the upstream open-source project InvokePPV/overflux
 *     (MIT, see LICENSE). Its own name/env-prefix (OVERFLUX_*) is kept as is,
 *     because that is the API of the upstream code.
 *   - On top of it this file carries LOCAL PATCHES (listed below): the opencode
 *     v2 compatibility fixes, the Tor exit-IP rotation, the Cloudflare WARP
 *     egress channels and the fail-closed behaviour.
 *   - The surrounding scripts (start/stop/status/install/rollback/warp/*) are
 *     a separate local layer written for this package, not upstream code.
 *
 * Upstream assumptions that do NOT hold for opencode v2 (2.4.5):
 *   1. upstream writes ~/.config/opencode/opencode.jsonc with "http.proxy" —
 *      key does not exist in opencode v2 schema (additionalProperties:false),
 *      and it would shadow the real ~/.config/opencode/opencode.json.
 *      -> auto-configure is OFF by default (OVERFLUX_AUTOCONFIG=1 to enable).
 *   2. upstream falls back to a DIRECT connection when Tor is down (real IP leak).
 *      -> fail-closed by default (OVERFLUX_ALLOW_DIRECT=1 to allow).
 *   3. upstream listens as a generic forward proxy: any local process could
 *      tunnel arbitrary hosts through it and leak their Authorization header
 *      to opencode.ai.
 *      -> Host guard: only origin-form requests addressed to us are accepted.
 *   4. upstream truncates error bodies to 250 chars but forwards the upstream
 *      content-length header -> client hangs on every 4xx/5xx.
 *      -> full body + correct headers.
 *
 * Extra: tor control-port password, file logging, configurable tor binary,
 * optional session headers, clean exit on EADDRINUSE.
 *
 * PATCH #2 (2026-12-06) — "rotation hygiene", after measuring the live traffic:
 *   A. upstream picks the exit country by attempt index (countries[attempt-1]),
 *      so with MAX_TOR_ATTEMPTS=6 only the first 6 of the 20 configured
 *      countries were ever used -> tiny exit-IP pool -> per-IP 429s.
 *      -> global rotating cursor: every attempt takes the NEXT country of the
 *         full list, across requests too.
 *   B. Tor rate-limits SIGNAL NEWNYM; 5 s was too tight to build the new
 *      circuit, so the first request after a rotation timed out (54 timeouts
 *      for one model in 30 min) and the user got a 502 instead of an answer.
 *      -> TOR_RETRY_DELAY_MS 8 s + CONNECT_TIMEOUT_MS 25 s.
 *   C. the 10-minute per-model quota pause disabled rotation exactly when a
 *      fresh exit was the only way through -> dead window.
 *      -> pause is 3 min and still rotates (2 attempts), so it recovers fast.
 *   D. log lines had no request id -> concurrent requests could not be paired
 *      with their responses. -> req=<id> on every request/response line.
 *   E. the 429 body was only logged for the last attempt -> the reason for the
 *      rate limit was invisible. -> 429 body is now logged on every attempt.
 *   F. a request whose last attempt died on a Tor/SOCKS error answered 502 and
 *      burned 90+ s, hiding the upstream's real 429 (and its Retry-After).
 *      -> the last upstream error is remembered and returned instead of 502,
 *         exits that reject the SOCKS connection are marked dead and skipped,
 *         and every request has a wall-clock budget (REQUEST_BUDGET_MS).
 *   I. the 429 blocker is a RATE-LIMITED EXIT IP (shared with every other user
 *      of that Tor exit), not the daily allowance — proof: the same account
 *      keeps getting 200 on some exits while others answer 429 in the same
 *      minute. Capping the attempts while a model was "paused" therefore cut
 *      the chances of finding a clean exit exactly when it mattered.
 *      -> 10 attempts, hot exits skipped for 5 min, the pause no longer
 *         reduces the attempts.
 *
 * Original file is preserved by git (git diff / git checkout -- main.js).
 */

const http = require('http');
const https = require('https');
const net = require('net');
const fs = require('fs');
const path = require('path');
const { exec, spawn } = require('child_process');
const { randomUUID } = require('crypto');

let SocksProxyAgent = null;
try {
    SocksProxyAgent = require('socks-proxy-agent').SocksProxyAgent;
} catch (err) {}

const ENV_BOOL = (v, dflt) => {
    if (v === undefined || v === null || v === '') return dflt;
    return ['1', 'true', 'yes', 'on'].includes(String(v).toLowerCase());
};

const CONFIG = {
    PORT: process.env.PORT || 9999,
    HOST: process.env.HOST || '127.0.0.1',
    TARGET_HOST: process.env.TARGET_HOST || 'opencode.ai',
    TARGET_PORT: parseInt(process.env.TARGET_PORT || '443', 10),
    // https for the real upstream; http only for local self-tests
    TARGET_SCHEME: process.env.TARGET_SCHEME || 'https',
    MAX_TOR_ATTEMPTS: parseInt(process.env.MAX_TOR_ATTEMPTS || '10', 10),
    // Tor rate-limits SIGNAL NEWNYM ("Rate limiting NEWNYM request: delaying by N seconds"),
    // so a short pause means the next attempt reuses the same circuit and the same exit IP.
    // 6 s leaves room for tor's own ~5 s limiter and still lets the new circuit be built.
    TOR_RETRY_DELAY_MS: parseInt(process.env.TOR_RETRY_DELAY_MS || '6000', 10),
    CONNECT_TIMEOUT_MS: parseInt(process.env.CONNECT_TIMEOUT_MS || '15000', 10),
    FALLBACK_TIMEOUT_MS: parseInt(process.env.FALLBACK_TIMEOUT_MS || '30000', 10),
    // PATCH #7: Node's request option `timeout` is a SOCKET IDLE timer (it
    // fires when the socket sees no data for that long), NOT a connect
    // timeout. It used to be CONNECT_TIMEOUT_MS (15 s) for every proxied
    // request, so any answer that took longer than 15 s was killed - and a
    // multi-megabyte body (a 3.4 MB / 985-message session) ALWAYS took
    // longer, because the pause between the upload and the first byte of the
    // answer is part of that idle time. The channel was then parked as
    // "dead" for 15 minutes although the tunnel was fine, and once all five
    // channels were parked the proxy fell back to tor, whose exit IPs were
    // already over the daily free allowance -> the client saw a bogus
    // "You've used today's free messages".
    // 0 = the socket idle timer is off; the phases are bounded explicitly:
    // FIRST_BYTE_TIMEOUT_MS (answer) and SILENCE_TIMEOUT_MS (stream gaps).
    SOCKET_TIMEOUT_MS: parseInt(process.env.SOCKET_TIMEOUT_MS || '0', 10),
    // PATCH #7: how long a WARP channel is parked after a REAL tunnel
    // failure. The healer (warp\heal-channels.ps1) repairs a channel in
    // about a minute, so the old 15 min kept a working channel out of
    // rotation long after it had been repaired.
    WARP_DEAD_SKIP_MS: parseInt(process.env.WARP_DEAD_SKIP_MS || '120000', 10),
    // PATCH #7: a stored upstream error is only replayed while it is this
    // fresh - a stale quota message must not be shown as the reason for an
    // unrelated timeout.
    STORED_ERROR_MAX_AGE_MS: parseInt(process.env.STORED_ERROR_MAX_AGE_MS || '120000', 10),
    // PATCH #7: deadline for the response HEADERS (the upstream accepted the
    // request but has not sent a single byte yet). A big context needs a
    // long prefill, so this must be much larger than a connect timeout.
    // Measured on the live stand: a 3.4 MB / 990-message session produced its
    // first answer byte after 20-60 s.
    HEADERS_TIMEOUT_MS: parseInt(process.env.HEADERS_TIMEOUT_MS || '120000', 10),
    TOR_CONTROL_PASSWORD: process.env.TOR_CONTROL_PASSWORD || '',
    ALLOW_DIRECT: ENV_BOOL(process.env.OVERFLUX_ALLOW_DIRECT, false),
    SESSION_HEADERS: ENV_BOOL(process.env.OVERFLUX_SESSION_HEADERS, false),
    AUTOCONFIG: ENV_BOOL(process.env.OVERFLUX_AUTOCONFIG, false),
    TOR_EXE: process.env.TOR_EXE || '',
    // when the launcher owns the Tor lifecycle, the proxy must not start its own
    NO_TOR_LAUNCH: ENV_BOOL(process.env.OVERFLUX_NO_TOR_LAUNCH, false),
    // self-test knob: ignore Tor even if it is running (used against a local mock)
    FORCE_DIRECT: ENV_BOOL(process.env.OVERFLUX_FORCE_DIRECT, false),
    // self-test knob: exercise the retry/rotation loop against a local mock
    // without touching the real tor control port
    FORCE_ROTATION: ENV_BOOL(process.env.OVERFLUX_FORCE_ROTATION, false),
    LOG_FILE: process.env.LOG_FILE || '',
    // PATCH #8: rotation of the log file. The log grew to ~10 MB in two days
    // of normal use and nothing ever cut it, so every reader had to load a
    // huge file. When the file passes this size it is renamed to <name>.1 and
    // a new one is started; older ones are kept up to LOG_KEEP.
    LOG_MAX_BYTES: parseInt(process.env.OVERFLUX_LOG_MAX_BYTES || String(20 * 1024 * 1024), 10),
    LOG_KEEP: parseInt(process.env.OVERFLUX_LOG_KEEP || '3', 10),
    // PATCH #8: deadline for the response HEADERS of a WARP channel. A WARP
    // account degrades slowly: the tunnel stays up but the answers stop
    // coming. Waiting the full 120 s of the generic deadline wasted the whole
    // request budget on one sick channel, so a WARP attempt gets a shorter
    // deadline and its channel is parked when it misses it.
    WARP_HEADERS_TIMEOUT_MS: parseInt(process.env.OVERFLUX_WARP_HEADERS_TIMEOUT_MS || '60000', 10),
    // PATCH #8: how long a WARP channel is parked after it missed the headers
    // deadline (slow, not dead - the healer does not need to rebuild it).
    WARP_SLOW_SKIP_MS: parseInt(process.env.OVERFLUX_WARP_SLOW_SKIP_MS || '300000', 10),
    // PATCH #8: the WARP ban/dead state survives a proxy restart
    WARP_STATE_FILE: process.env.OVERFLUX_WARP_STATE_FILE
        || path.join(__dirname, '..', 'run', 'warp-state.json'),
    // PATCH #2/G: log the shape of the inbound request (header names + masked
    // values + body structure). Needed to compare the real OpenCode client
    // request with a hand-made one — the credentials are never printed.
    LOG_REQ_HEADERS: ENV_BOOL(process.env.OVERFLUX_LOG_REQ_HEADERS, true),
    // how long a model stays in "quota pause" after all attempts hit 429
    QUOTA_PAUSE_MS: parseInt(process.env.QUOTA_PAUSE_MS || '60000', 10),
    // PATCH #2/F: wall-clock budget for one client request. Without it a failing
    // request could burn 90+ s (6 attempts x 8 s NEWNYM delay) and then return
    // 502 instead of the upstream's 429.
    REQUEST_BUDGET_MS: parseInt(process.env.REQUEST_BUDGET_MS || '90000', 10),
    // PATCH #6: watchdog of silence. The upstream can send the response
    // headers and then stop sending bytes (the model went quiet / the exit
    // stopped passing traffic). The client then waits forever - opencode
    // shows "the session hangs and thinks" until its own chunk timeout.
    // Without a guard the proxy keeps the stream open indefinitely, so we cut
    // it and the client gets a clear broken connection it can retry.
    // Two thresholds: before the first byte a long reasoning is still normal
    // (FIRST_BYTE_TIMEOUT_MS), after it the stream must keep moving
    // (SILENCE_TIMEOUT_MS). 0 disables the watchdog.
    SILENCE_TIMEOUT_MS: parseInt(process.env.SILENCE_TIMEOUT_MS || '45000', 10),
    FIRST_BYTE_TIMEOUT_MS: parseInt(process.env.FIRST_BYTE_TIMEOUT_MS || '120000', 10),
    // PATCH #2/I: how long an exit that answered 429 is considered hot
    HOT_EXIT_SKIP_MS: parseInt(process.env.HOT_EXIT_SKIP_MS || '300000', 10),
    // PATCH #2/J: how long a country with a connection-level failure is skipped
    DEAD_EXIT_SKIP_MS: parseInt(process.env.DEAD_EXIT_SKIP_MS || '900000', 10),
    // PATCH #3: one wide ExitNodes set (all allowed countries at once) instead
    // of pinning a single country per attempt. Measured 2026-12-06: inside one
    // country tor handed out only ~5 distinct exit IPs per 10 rotations, so the
    // per-exit-IP daily free-message allowance ran out after a handful of
    // requests and every later attempt walked into a burned exit.
    WIDE_EXIT_SET: ENV_BOOL(process.env.OVERFLUX_WIDE_EXITS, true),
    // PATCH #3: how long an exit that answered 429 stays excluded from tor
    BURNED_EXIT_TTL_MS: parseInt(process.env.BURNED_EXIT_TTL_MS || '21600000', 10),
    // PATCH #3: upper bound for the ExcludeExitNodes list
    MAX_EXCLUDED_EXITS: parseInt(process.env.MAX_EXCLUDED_EXITS || '60', 10),
    // PATCH #3: the burned-exit list survives a proxy restart
    BURNED_EXITS_FILE: process.env.BURNED_EXITS_FILE
        || path.join(__dirname, '..', 'run', 'burned-exits.json'),
    // PATCH #4: extra egress channels - Cloudflare WARP over userspace
    // wireguard, one local SOCKS5 port per WARP account.
    WARP_PORTS: (process.env.OVERFLUX_WARP_PORTS || '')
        .split(',').map((s) => parseInt(String(s).trim(), 10))
        .filter((n) => Number.isInteger(n) && n > 0),
    // PATCH #4: how many consecutive Tor 429s before a request hops to WARP
    WARP_AFTER_TOR_429S: parseInt(process.env.OVERFLUX_WARP_AFTER || '3', 10),
    // PATCH #4: how long a WARP channel is skipped after it answered 429
    WARP_BURN_MS: parseInt(process.env.OVERFLUX_WARP_BURN_MS || '1800000', 10),
    // PATCH #4: which egress is the primary one. 'warp' = WARP channels first
    // (one Cloudflare account each -> its own egress IP), tor is the fallback;
    // 'tor' = the old behaviour (tor first, WARP only when tor keeps 429ing).
    EGRESS_ORDER: (process.env.OVERFLUX_EGRESS_ORDER || 'warp').toLowerCase(),
    // PATCH #4: use the IPv6 address of the WARP tunnel for the upstream.
    // Every WARP account has its OWN IPv6 /64 (the IPv4 is shared by all WARP
    // users), so the IPv6 path gives every account its own quota bucket.
    WARP_IPV6: ENV_BOOL(process.env.OVERFLUX_WARP_IPV6, true),
    // how long a resolved AAAA record is reused
    DNS_TTL_MS: parseInt(process.env.OVERFLUX_DNS_TTL_MS || '600000', 10),
    COUNTRY_NODES: [
        'de', 'fr', 'nl', 'se', 'fi', 'ch', 'gb', 'at', 'cz', 'pl',
        'it', 'es', 'no', 'dk', 'be', 'ie', 'us', 'ca', 'jp', 'kr'
    ],
    TOR_PORTS: [
        { socks: 9050, control: 9051 },
        { socks: 9052, control: 9053 },
        { socks: 9054, control: 9055 },
        { socks: 9150, control: 9151 }
    ]
};

let activeTorPort = null;
let activeControlPort = 9051;
let torProcess = null;
let logStream = null;

// PATCH #2/A: rotating cursor over ALL configured countries.
// The old code used countries[attempt-1], which meant only de/fr/nl/se/fi/ch
// were ever used -> the same handful of exit IPs -> constant per-IP 429s.
let countryCursor = Math.floor(Math.random() * CONFIG.COUNTRY_NODES.length);
// PATCH #2/F: countries whose exit cannot be used at all ("socks5 proxy
// rejected connection") are remembered and skipped afterwards.
const deadCountries = new Map(); // country -> timestamp when it may be used again
// PATCH #2/I: an exit that just answered 429 stays hot for a while (the limit
// on that exit IP lasts minutes). Remembering them keeps every request from
// re-trying the same burned exits — this is what raises the hit rate.
const hotCountries = new Map(); // country -> timestamp when it may be used again
function nextCountry() {
    const now = Date.now();
    for (const [c, t] of hotCountries) if (t <= now) hotCountries.delete(c);
    for (const [c, t] of deadCountries) if (t <= now) deadCountries.delete(c);
    for (let i = 0; i < CONFIG.COUNTRY_NODES.length; i++) {
        const cc = CONFIG.COUNTRY_NODES[countryCursor % CONFIG.COUNTRY_NODES.length];
        countryCursor = (countryCursor + 1) % CONFIG.COUNTRY_NODES.length;
        if (deadCountries.has(cc)) continue;
        if (hotCountries.has(cc)) continue;
        return cc;
    }
    // every country is hot/dead -> take the one that failed longest ago
    let best = CONFIG.COUNTRY_NODES[countryCursor % CONFIG.COUNTRY_NODES.length];
    let bestT = Infinity;
    for (const [c, t] of hotCountries) if (t < bestT) { bestT = t; best = c; }
    hotCountries.delete(best);
    return best;
}

// PATCH #3: exit-IP pool management.
// opencode.ai gives every exit IP its own daily free-message allowance and
// every request that lands on an exit spends it. tor keeps handing back the
// SAME exit nodes, so the pool runs dry after a handful of requests and the
// client starts seeing 429 again. PATCH #3 keeps burned exits out of tor's
// exit selection:
//   burnedExits: exit fingerprint -> { until, nick }
const burnedExits = new Map(); // fingerprint -> { until, nick }

// PATCH #4: WARP egress channels (one Cloudflare WARP account each, served
// by a local userspace wireguard client). A WARP account has ONE egress IP,
// so a channel that answers 429 is parked for a while and the request goes
// back to tor.
const warpBurned = new Map(); // port -> timestamp when it may be used again
// PATCH #7: a channel that failed at the CONNECTION level (the tunnel itself
// is broken) is parked separately from one that merely ran out of time while
// the upstream was thinking. The old code parked both for 15 minutes, so a
// single slow answer could take a healthy channel out of the pool; five such
// events emptied the whole WARP pool and pushed the traffic to tor, whose
// exit IPs were already over the daily free allowance - the client then saw
// a bogus "You've used today's free messages".
const warpDead = new Map(); // port -> timestamp when it may be used again
// PATCH #4: consecutive 429s per WARP channel -> the ban grows (30 min, 1 h,
// 2 h, ... up to 6 h), because the allowance of an exhausted egress IP comes
// back only at the daily reset.
const warpStrikes = new Map(); // port -> number of consecutive 429s
// PATCH #4: round-robin cursor over the WARP channels, so the daily allowance
// of every WARP account is used evenly instead of burning the first one.
let warpCursor = 0;

// PATCH #8: the WARP state (burned until, dead until, strike count) used to
// live only in memory, so a proxy restart forgot that a channel was out of
// quota and put it straight back into rotation. It is now saved to
// run\warp-state.json and restored at start.
function saveWarpState() {
    try {
        const data = {
            savedAt: new Date().toISOString(),
            burned: Object.fromEntries([...warpBurned]),
            dead: Object.fromEntries([...warpDead]),
            strikes: Object.fromEntries([...warpStrikes])
        };
        fs.mkdirSync(path.dirname(CONFIG.WARP_STATE_FILE), { recursive: true });
        fs.writeFileSync(CONFIG.WARP_STATE_FILE, JSON.stringify(data));
    } catch (e) { /* diagnostics must never break the request */ }
}

function loadWarpState() {
    try {
        if (!fs.existsSync(CONFIG.WARP_STATE_FILE)) return;
        const data = JSON.parse(fs.readFileSync(CONFIG.WARP_STATE_FILE, 'utf8'));
        const now = Date.now();
        let burned = 0;
        for (const [p, t] of Object.entries(data.burned || {})) {
            const port = parseInt(p, 10);
            if (Number.isInteger(port) && t > now) { warpBurned.set(port, t); burned++; }
        }
        let dead = 0;
        for (const [p, t] of Object.entries(data.dead || {})) {
            const port = parseInt(p, 10);
            if (Number.isInteger(port) && t > now) { warpDead.set(port, t); dead++; }
        }
        for (const [p, n] of Object.entries(data.strikes || {})) {
            const port = parseInt(p, 10);
            if (Number.isInteger(port) && n > 0) warpStrikes.set(port, n);
        }
        if (burned || dead) log(`restored WARP state: ${burned} burned, ${dead} dead channel(s) from ${CONFIG.WARP_STATE_FILE}`);
    } catch (e) { /* a broken file must not stop the proxy */ }
}

/** PATCH #8: machine readable state, served on GET /health. */
function healthSnapshot() {
    const now = Date.now();
    const healthy = healthyWarpPorts();
    const paused = [];
    for (const [m, v] of quotaState) if (v.pauseUntil > now) paused.push(m);
    const secs = (t) => Math.max(0, Math.round((t - now) / 1000));
    const ok = Boolean(activeTorPort) || healthy.length > 0;
    return {
        status: ok ? 'ok' : 'degraded',
        pid: process.pid,
        uptimeSec: Math.round((now - startedAt) / 1000),
        startedAt: new Date(startedAt).toISOString(),
        tor: { port: activeTorPort, control: activeControlPort },
        warp: {
            configured: CONFIG.WARP_PORTS,
            healthy,
            burned: Object.fromEntries([...warpBurned].map(([p, t]) => [p, secs(t)])),
            dead: Object.fromEntries([...warpDead].map(([p, t]) => [p, secs(t)])),
            strikes: Object.fromEntries([...warpStrikes])
        },
        burnedExits: burnedExits.size,
        quotaPausedModels: paused,
        logBytes
    };
}
function healthyWarpPorts() {
    const now = Date.now();
    for (const [p, t] of warpBurned) if (t <= now) warpBurned.delete(p);
    // PATCH #7: a channel parked as broken must not be used either.
    for (const [p, t] of warpDead) if (t <= now) warpDead.delete(p);
    return CONFIG.WARP_PORTS.filter((p) => !warpBurned.has(p) && !warpDead.has(p));
}

/** PATCH #8: a REAL connectivity check of one WARP channel.
 *  An open SOCKS5 port proves nothing: wireproxy keeps the port open even when
 *  the WireGuard handshake never completes, so the proxy can "believe" in a
 *  channel that is dead. The probe goes through the channel to the outside
 *  world and returns the exit IPv6.
 *  The probe endpoint is only trusted if at least one channel answers - a
 *  broken probe service must not park the whole pool. */
function probeWarpChannel(port, timeoutMs = 6000) {
    return new Promise((resolve) => {
        let agent = null;
        let done = false;
        const finish = (r) => {
            if (done) return;
            done = true;
            try { if (agent) agent.destroy(); } catch (e) { /* ignore */ }
            resolve(r);
        };
        if (!SocksProxyAgent) { resolve({ port, alive: false, ip: '', error: 'no socks agent' }); return; }
        try {
            // socks5h -> the hostname is resolved THROUGH the tunnel (IPv6).
            // api64.ipify.org has no A record, and a local resolve would fail
            // on a host without an IPv6 default route.
            agent = new SocksProxyAgent(`socks5h://127.0.0.1:${port}`);
        } catch (e) {
            resolve({ port, alive: false, ip: '', error: String(e.message || e) });
            return;
        }
        let req;
        try {
            req = https.get({
                hostname: 'api64.ipify.org',
                path: '/',
                method: 'GET',
                agent,
                timeout: timeoutMs
            }, (res) => {
                const chunks = [];
                res.on('data', (c) => { if (chunks.length < 128) chunks.push(c); });
                res.on('end', () => {
                    const ip = Buffer.concat(chunks).toString('utf8').trim();
                    const ok = res.statusCode === 200 && /^[0-9a-f:]+$/i.test(ip);
                    finish({ port, alive: ok, ip: ok ? ip : '', error: ok ? '' : `http ${res.statusCode}` });
                });
            });
        } catch (e) {
            finish({ port, alive: false, ip: '', error: String(e.message || e) });
            return;
        }
        req.on('timeout', () => { try { req.destroy(); } catch (e) { /* ignore */ } finish({ port, alive: false, ip: '', error: 'timeout' }); });
        req.on('error', (e) => finish({ port, alive: false, ip: '', error: String(e.message || e) }));
    });
}

/** Next WARP channel to try (round-robin over the healthy ones). */
function nextWarpPort() {
    const healthy = healthyWarpPorts();
    if (!healthy.length) return null;
    for (let i = 0; i < healthy.length; i++) {
        const p = healthy[(warpCursor + i) % healthy.length];
        if (p) { warpCursor = (warpCursor + i + 1) % healthy.length; return p; }
    }
    return null;
}

// PATCH #4: AAAA records of the upstream, resolved through the WARP tunnel
// itself (DoH) and cached for a few minutes.
const dnsCache = new Map(); // port -> { addr, at }

/** Resolve the upstream AAAA through the given WARP channel. */
function resolveUpstreamIPv6(port) {
    return new Promise((resolve) => {
        const cached = dnsCache.get(port);
        if (cached && Date.now() - cached.at < CONFIG.DNS_TTL_MS) return resolve(cached.addr);
        if (!SocksProxyAgent) return resolve(null);
        const agent = new SocksProxyAgent(`socks5://127.0.0.1:${port}`);
        const req = https.get({
            hostname: 'cloudflare-dns.com',
            path: `/dns-query?name=${encodeURIComponent(CONFIG.TARGET_HOST)}&type=AAAA`,
            headers: { accept: 'application/dns-json' },
            agent,
            timeout: 15000
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => { if (chunks.length < 32) chunks.push(c); });
            res.on('end', () => {
                try {
                    const data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                    const aaaa = (data.Answer || []).find((a) => a.type === 28 && a.data);
                    if (aaaa) {
                        dnsCache.set(port, { addr: aaaa.data, at: Date.now() });
                        return resolve(aaaa.data);
                    }
                } catch (e) { /* fall through */ }
                resolve(null);
            });
        });
        req.on('timeout', () => { req.destroy(); resolve(null); });
        req.on('error', () => resolve(null));
    });
}

// opencode.ai counts free messages PER ACCOUNT (daily allowance, resets 03:00 MSK).
// When one request has burned every attempt on 429 across different exits, the
// account allowance is almost certainly exhausted -> stop hammering the API and
// answer quickly until the pause expires. The pause stays SHORT (3 min) and
// still rotates, so a fresh exit can rescue the request immediately after.
const QUOTA_PAUSE_MS = CONFIG.QUOTA_PAUSE_MS;
// opencode.ai counts free messages PER ACCOUNT *and* PER MODEL: every model has
// its own daily allowance. So the pause must be tracked per model — a global
// pause would block models whose quota is still available.
const quotaState = new Map(); // model -> { pauseUntil, failures }

// PATCH #5: the last real upstream error per model. When a request dies on the
// network (no upstream answer at all) the proxy used to answer 502, which is
// a lie: the real reason is the daily free-message allowance, and the client
// showed "Provider request failed with HTTP 502" instead of the truth.
const lastModelErrors = new Map(); // model -> { status, headers, body, resetAt }

/* ------------------------------- logging -------------------------------- */
let logBytes = 0;
let logRotating = false;
const startedAt = Date.now();

// PATCH #8: move the log aside when it is too big. The write stream must be
// closed first: Windows does not rename a file that is open for writing.
function rotateLogFile() {
    if (!CONFIG.LOG_FILE || CONFIG.LOG_MAX_BYTES <= 0) return false;
    try {
        if (logStream) { logStream.end(); logStream = null; }
        if (!fs.existsSync(CONFIG.LOG_FILE)) { logBytes = 0; return false; }
        const size = fs.statSync(CONFIG.LOG_FILE).size;
        if (size < CONFIG.LOG_MAX_BYTES) { logBytes = size; return false; }
        for (let i = CONFIG.LOG_KEEP - 1; i >= 1; i--) {
            const from = `${CONFIG.LOG_FILE}.${i}`;
            if (!fs.existsSync(from)) continue;
            try { fs.rmSync(`${CONFIG.LOG_FILE}.${i + 1}`, { force: true }); } catch (e) {}
            try { fs.renameSync(from, `${CONFIG.LOG_FILE}.${i + 1}`); } catch (e) {}
        }
        try { fs.rmSync(`${CONFIG.LOG_FILE}.1`, { force: true }); } catch (e) {}
        fs.renameSync(CONFIG.LOG_FILE, `${CONFIG.LOG_FILE}.1`);
        logBytes = 0;
        return true;
    } catch (e) {
        return false;
    }
}

function logLine(level, msg) {
    const stamp = new Date().toISOString();
    const line = `[${stamp}] [${level}] ${msg}`;
    console.log(line);
    if (!logStream && CONFIG.LOG_FILE && !logRotating) {
        // the stream failed or was closed by a rotation -> open it again
        logRotating = true;
        openLogFile();
        logRotating = false;
    }
    if (logStream) {
        try {
            logStream.write(line + '\n');
            logBytes += Buffer.byteLength(line) + 1;
            if (!logRotating && CONFIG.LOG_MAX_BYTES > 0 && logBytes >= CONFIG.LOG_MAX_BYTES) {
                logRotating = true;
                const rotated = rotateLogFile();
                openLogFile();
                logRotating = false;
                if (rotated) {
                    const limitText = CONFIG.LOG_MAX_BYTES >= 1048576
                        ? `${Math.round(CONFIG.LOG_MAX_BYTES / 1048576)} MB`
                        : `${Math.round(CONFIG.LOG_MAX_BYTES / 1024)} KB`;
                    const note = `[${new Date().toISOString()}] [INFO] log rotated (limit ${limitText}, kept ${CONFIG.LOG_KEEP})`;
                    try { logStream.write(note + '\n'); } catch (e) {}
                }
            }
        } catch (e) {}
    }
}
const log = (m) => logLine('INFO', m);
const warn = (m) => logLine('WARN', m);
const err = (m) => logLine('ERROR', m);

function openLogFile() {
    if (!CONFIG.LOG_FILE) return;
    try {
        fs.mkdirSync(path.dirname(CONFIG.LOG_FILE), { recursive: true });
        rotateLogFile();
        logStream = fs.createWriteStream(CONFIG.LOG_FILE, { flags: 'a' });
        logStream.on('error', () => {});
        try { logBytes = fs.statSync(CONFIG.LOG_FILE).size; } catch (e) { logBytes = 0; }
        console.log(`[${new Date().toISOString()}] [INFO] log file: ${CONFIG.LOG_FILE}`);
    } catch (e) {
        console.error(`[${new Date().toISOString()}] [ERROR] cannot open log file ${CONFIG.LOG_FILE}: ${e.message}`);
    }
}

/* ------------------------------ tor helpers ----------------------------- */
function isPortOpen(port) {
    return new Promise((resolve) => {
        const socket = new net.Socket();
        socket.setTimeout(1000);
        socket.on('connect', () => { socket.destroy(); resolve(true); });
        socket.on('error', () => { socket.destroy(); resolve(false); });
        socket.on('timeout', () => { socket.destroy(); resolve(false); });
        socket.connect(port, '127.0.0.1');
    });
}

function runCmd(command) {
    return new Promise((resolve) => {
        exec(command, (e) => resolve(!e));
    });
}

function findTorExecutable() {
    const userHome = process.env.USERPROFILE || process.env.HOME || '';
    const candidates = [
        CONFIG.TOR_EXE,
        path.join(__dirname, '..', 'tor', 'tor.exe'),
        path.join(__dirname, 'tor_bin', 'Tor', 'tor.exe'),
        path.join(__dirname, 'tor_bin', 'tor.exe'),
        path.join(userHome, 'Desktop', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe'),
        path.join(userHome, 'AppData', 'Local', 'Tor Browser', 'Browser', 'TorBrowser', 'Tor', 'tor.exe')
    ].filter(Boolean);

    for (const cand of candidates) {
        if (fs.existsSync(cand)) return cand;
    }
    return null;
}

async function ensureTorInstalled() {
    for (const pair of CONFIG.TOR_PORTS) {
        if (await isPortOpen(pair.socks)) {
            activeTorPort = pair.socks;
            activeControlPort = pair.control;
            log(`tor already active on port ${activeTorPort} (control ${activeControlPort})`);
            return true;
        }
    }

    const foundTorExe = CONFIG.NO_TOR_LAUNCH ? null : findTorExecutable();
    if (foundTorExe) {
        log(`launching tor binary: ${foundTorExe}`);
        return launchEmbeddedTor(foundTorExe);
    }

    if (process.platform !== 'win32') {
        const hasSystemTor = await runCmd('which tor');
        if (hasSystemTor) {
            log('starting system tor daemon...');
            torProcess = spawn('tor', ['--SocksPort', '9050', '--ControlPort', '9051', '--CookieAuthentication', '0'], { stdio: 'ignore', detached: true });
            torProcess.unref();
            await sleep(3000);
            await detectTorServices();
            return true;
        }
    }

    warn('Tor is NOT running locally (ports 9050/9051 closed).');
    if (!CONFIG.ALLOW_DIRECT) {
        warn('fail-closed mode: requests will be rejected with 503 until Tor is up.');
    } else {
        warn('OVERFLUX_ALLOW_DIRECT=1 -> requests will fall back to a DIRECT connection (real IP leak).');
    }
    return false;
}

async function launchEmbeddedTor(torExe) {
    const torrcPath = path.join(__dirname, '..', 'tor', 'torrc');
    const dataDir = path.join(__dirname, '..', 'tor', 'data');

    if (!fs.existsSync(torrcPath)) {
        const defaultTorrc = [
            'SocksPort 9050',
            'ControlPort 9051',
            'CookieAuthentication 0',
            `DataDirectory ${dataDir}`,
            'UseBridges 0',
            'StrictNodes 0',
            'MaxCircuitDirtiness 10',
            'NewCircuitPeriod 10',
            ''
        ].join('\r\n');
        fs.writeFileSync(torrcPath, defaultTorrc);
    }

    torProcess = spawn(torExe, ['-f', torrcPath], { stdio: 'ignore', detached: true });
    torProcess.unref();
    await sleep(3000);
    await detectTorServices();
    return true;
}

async function detectTorServices() {
    const wasNull = activeTorPort === null;
    for (const pair of CONFIG.TOR_PORTS) {
        if (await isPortOpen(pair.socks)) {
            activeTorPort = pair.socks;
            activeControlPort = pair.control;
            if (wasNull) {
                // first detection after start: drop any country pin left from a
                // previous run, it can block circuit building entirely
                requestNewTorIdentity(CONFIG.WIDE_EXIT_SET ? 'WIDE' : null, !CONFIG.WIDE_EXIT_SET).then((ok) => {
                    if (ok) {
                        log(CONFIG.WIDE_EXIT_SET
                            ? 'applied the wide exit policy on tor'
                            : 'cleared stale ExitNodes restriction on tor');
                    }
                });
            }
            return;
        }
    }
    activeTorPort = null;
}

/** Ask tor for a fresh circuit, optionally pinned to a country exit node.
 *  reset=true clears the ExitNodes restriction (back to "any exit").
 *  A stale country pin can deadlock the client: with UseBridges the only
 *  possible guard is a bridge, and if the pinned country has no reachable
 *  relay tor fails with "Failed to find node for hop #1" forever. */
function requestNewTorIdentity(countryCode = null, reset = false) {
    return new Promise((resolve) => {
        if (!activeControlPort) return resolve(false);
        const client = net.createConnection({ port: activeControlPort, host: '127.0.0.1' }, () => {
            let command = CONFIG.TOR_CONTROL_PASSWORD
                ? `AUTHENTICATE "${CONFIG.TOR_CONTROL_PASSWORD}"\r\n`
                : 'AUTHENTICATE ""\r\n';
            if (reset) {
                command += 'SETCONF ExitNodes\r\n';
            } else if (countryCode === 'WIDE') {
                // PATCH #3: no country pin at all -> tor picks any exit in the
                // world, minus the burned ones (see syncExcludedExits).
                // A country restriction must NOT be used here: this tor build
                // deadlocks on it ("0% of exit bw" -> it needs microdescriptors
                // to build a restricted path, but it needs a circuit to fetch
                // them). Measured 2026-12-06: unpinned gave 8 distinct exit IPs
                // per 10 rotations, a pinned country only ~5.
                command += 'SETCONF ExitNodes\r\n';
            } else if (countryCode) {
                // NOTE: the control protocol wants BARE values, the torrc-style
                // {a},{b} syntax is rejected with "Entry '{...}' is malformed".
                command += `SETCONF ExitNodes=${countryCode}\r\n`;
            }
            command += 'SIGNAL NEWNYM\r\nQUIT\r\n';
            client.write(command);
        });

        let buf = '';
        client.on('data', (d) => {
            buf += d.toString();
            if (buf.includes('250') && buf.includes('OK')) {
                client.end();
                resolve(true);
            }
        });
        client.on('close', () => resolve(/250 OK/.test(buf)));
        client.on('error', (e) => { warn(`control port error: ${e.message}`); resolve(false); });
        client.on('timeout', () => { client.destroy(); resolve(false); });
        client.setTimeout(5000);
    });
}

/** Send a raw command to the tor control port and return the full reply. */
function torControl(command, timeoutMs = 4000) {
    return new Promise((resolve) => {
        if (!activeControlPort) return resolve('');
        const client = net.createConnection({ port: activeControlPort, host: '127.0.0.1' }, () => {
            let cmd = CONFIG.TOR_CONTROL_PASSWORD
                ? `AUTHENTICATE "${CONFIG.TOR_CONTROL_PASSWORD}"\r\n`
                : 'AUTHENTICATE ""\r\n';
            cmd += command + '\r\nQUIT\r\n';
            client.write(cmd);
        });
        let buf = '';
        client.on('data', (d) => {
            buf += d.toString();
            if (buf.includes('closing connection')) client.end();
        });
        client.on('close', () => resolve(buf));
        client.on('error', () => resolve(buf));
        client.setTimeout(timeoutMs, () => { client.destroy(); resolve(buf); });
    });
}

/** Which exit node is serving us right now? tor's circuit-status lists the
 *  hops of every circuit; the last hop of a user circuit is the exit node.
 *  tor 0.4.9 with Conflux labels them CONFLUX_LINKED, older builds GENERAL.
 *  maxAgeMs: only circuits built within that window count — the circuit that
 *  served a request may have been built long before the request started. */
async function currentExitNode(maxAgeMs = 180000) {
    const out = await torControl('GETINFO circuit-status');
    const cutoff = new Date(Date.now() - maxAgeMs).toISOString().replace('Z', '');
    let best = null;
    for (const line of out.split(/\r?\n/)) {
        if (!/ BUILT /.test(line)) continue;
        if (!/PURPOSE=GENERAL/.test(line) && !/PURPOSE=CONFLUX_LINKED/.test(line)) continue;
        const hops = [...line.matchAll(/\$([0-9A-F]{40})~([^,\s]*)/g)];
        if (hops.length < 3) continue;
        const created = (line.match(/TIME_CREATED=([0-9T:.\-]+)/) || [])[1] || '';
        if (created && created < cutoff) continue;
        const cand = { fp: hops[hops.length - 1][1], nick: hops[hops.length - 1][2], created };
        if (!best || cand.created > best.created) best = cand;
    }
    return best;
}

/** Remember that an exit is unusable for now. */
function burnExit(fp, nick, ttlMs) {
    if (!fp) return;
    burnedExits.set(fp, { until: Date.now() + ttlMs, nick: nick || '' });
}

/** Push the burned-exit list into tor so it stops picking those exits.
 *  Bare comma separated fingerprints — the control protocol rejects the
 *  torrc-style {a},{b} syntax ("Entry '{...}' is malformed"). */
async function syncExcludedExits() {
    const now = Date.now();
    for (const [fp, v] of burnedExits) if (v.until <= now) burnedExits.delete(fp);
    const fps = [...burnedExits.keys()].slice(-CONFIG.MAX_EXCLUDED_EXITS);
    saveBurnedExits();
    if (!fps.length) return;
    const reply = await torControl(`SETCONF ExcludeExitNodes=${fps.join(',')}`);
    if (/^513/m.test(reply)) {
        const why = (reply.split(/\r?\n/).find((l) => /^513/.test(l)) || '').trim();
        warn(`tor rejected the ExcludeExitNodes list (${why}) -> dropping it`);
        burnedExits.clear();
        saveBurnedExits();
        await torControl('SETCONF ExcludeExitNodes');
    }
}

/** PATCH #3: keep the burned-exit list across proxy restarts. */
function saveBurnedExits() {
    try {
        const data = [...burnedExits.entries()].map(([fp, v]) => ({ fp, nick: v.nick, until: v.until }));
        fs.mkdirSync(path.dirname(CONFIG.BURNED_EXITS_FILE), { recursive: true });
        fs.writeFileSync(CONFIG.BURNED_EXITS_FILE, JSON.stringify(data));
    } catch (e) { /* diagnostics must never break the request */ }
}

function loadBurnedExits() {
    try {
        if (!fs.existsSync(CONFIG.BURNED_EXITS_FILE)) return;
        const data = JSON.parse(fs.readFileSync(CONFIG.BURNED_EXITS_FILE, 'utf8'));
        const now = Date.now();
        let kept = 0;
        for (const item of (Array.isArray(data) ? data : [])) {
            if (!item || !item.fp || !item.until || item.until <= now) continue;
            burnedExits.set(item.fp, { until: item.until, nick: item.nick || '' });
            kept++;
        }
        if (kept) log(`restored ${kept} burned exit(s) from ${CONFIG.BURNED_EXITS_FILE}`);
    } catch (e) { /* a broken file must not stop the proxy */ }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/* --------------------------- request handling ---------------------------- */
function hostAllowed(hostHeader) {
    if (!hostHeader) return false;
    const h = String(hostHeader).toLowerCase().split(':')[0];
    const allowed = ['127.0.0.1', 'localhost', '::1', '[::1]'];
    return allowed.includes(h);
}

const server = http.createServer((req, res) => {
    // GUARD: this listener is a reverse proxy for one upstream host only.
    // A request addressed to any other Host would be forwarded to
    // opencode.ai together with its Authorization header -> credential leak.
    if (!hostAllowed(req.headers.host)) {
        err(`blocked request with foreign Host header: ${req.headers.host}`);
        res.writeHead(403, { 'content-type': 'text/plain' });
        res.end('Overflux: only requests addressed to the local proxy endpoint are accepted.');
        return;
    }

    // PATCH #8: /health - the watchdog no longer has to guess from open ports.
    // /health?probe=1 additionally probes every WARP channel for real: the
    // list above is what the proxy BELIEVES, the probe is what is true.
    const healthPath = (req.url || '').split('?')[0];
    if (req.method === 'GET' && (healthPath === '/health' || healthPath === '/healthz')) {
        const send = (obj) => {
            try {
                res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
                res.end(JSON.stringify(obj));
            } catch (e) {
                try { res.writeHead(500, { 'content-type': 'application/json' }); res.end('{"status":"error"}'); } catch (e2) { /* ignore */ }
            }
        };
        const wantsProbe = /[?&]probe=1/.test(req.url || '');
        if (!wantsProbe) {
            try { send(healthSnapshot()); } catch (e) { send({ status: 'error' }); }
            return;
        }
        Promise.all(CONFIG.WARP_PORTS.map((p) => probeWarpChannel(p, 6000))).then((results) => {
            const snap = healthSnapshot();
            const alive = results.filter((r) => r.alive).map((r) => r.port);
            const dead = results.filter((r) => !r.alive).map((r) => r.port);
            snap.warp.probed = {
                alive,
                dead,
                ips: Object.fromEntries(results.filter((r) => r.ip).map((r) => [r.port, r.ip]))
            };
            snap.warp.aliveCount = alive.length;
            // A channel that does not answer is dead in reality. Park it, so the
            // proxy stops routing requests to it - but only if the probe itself
            // works (at least one channel answered).
            if (alive.length > 0) {
                for (const r of results) {
                    if (!r.alive && !warpDead.has(r.port)) {
                        warpDead.set(r.port, Date.now() + 60000);
                        log(`warp channel 127.0.0.1:${r.port} did not answer the probe (${r.error}) -> parked for 1 min`);
                    }
                }
            }
            if (!alive.length && !snap.tor.port) snap.status = 'degraded';
            send(snap);
        }).catch(() => {
            try { send(healthSnapshot()); } catch (e) { send({ status: 'error' }); }
        });
        return;
    }

    const reqId = randomUUID().slice(0, 8);
    const requestChunks = [];
    req.on('data', (chunk) => requestChunks.push(chunk));
    req.on('end', () => {
        const bodyBuffer = Buffer.concat(requestChunks);
        let attempt = 0;
        let netErrors = 0;
        // PATCH #4: consecutive 429s on the tor channel inside this request
        let tor429s = 0;
        // which model is this request for? the quota is tracked per model
        let modelKey = 'unknown';
        try {
            const parsed = JSON.parse(bodyBuffer.toString('utf8'));
            if (parsed && typeof parsed.model === 'string') modelKey = parsed.model;
        } catch (e) { /* not JSON — keep 'unknown' */ }

        // PATCH #2/G: what exactly did the client send? Header names + masked
        // values, and the STRUCTURE of the body (no user content is logged).
        if (CONFIG.LOG_REQ_HEADERS) {
            try {
                const safe = {};
                for (const k of Object.keys(req.headers).sort()) {
                    safe[k] = /^(authorization|cookie|x-api-key|proxy-authorization)$/i.test(k)
                        ? `<len=${String(req.headers[k]).length}>`
                        : req.headers[k];
                }
                const b = bodyBuffer.toString('utf8');
                let shape = '';
                try {
                    const p = JSON.parse(b);
                    const keys = Object.keys(p);
                    const msgs = Array.isArray(p.messages) ? p.messages.length
                        : Array.isArray(p.input) ? p.input.length : 0;
                    shape = `keys=[${keys.join(',')}] model=${p.model || '-'} stream=${p.stream} msgs=${msgs} tools=${Array.isArray(p.tools) ? p.tools.length : 0} instructions=${p.instructions ? 'yes' : 'no'}`;
                } catch (e) {
                    shape = `non-json body (${b.length} chars)`;
                }
                log(`[req ${reqId}] inbound headers=${JSON.stringify(safe)}`);
                log(`[req ${reqId}] body ${bodyBuffer.length} bytes ${shape}`);
            } catch (e) { /* diagnostics must never break the request */ }
        }

        // PATCH #2/F: remember the last real upstream error, so a later network
        // failure still answers with the upstream's 429 (and its Retry-After)
        // instead of a useless 502.
        let lastUpstreamError = null;
        const requestStart = Date.now();

        function respondWithStoredError() {
            if (res.headersSent) return;
            if (!lastUpstreamError) {
                // PATCH #5: no upstream answer at all in this request -> use the
                // last real error of THIS model instead of a misleading 502.
                // PATCH #7: but only if that error is still fresh. A stale 429
                // (the daily allowance came back, or the error belonged to a
                // different situation) must not be replayed as the reason for
                // the current failure.
                const stored = lastModelErrors.get(modelKey);
                const fresh = stored && stored.at
                    ? (Date.now() - stored.at) <= CONFIG.STORED_ERROR_MAX_AGE_MS
                    : true;
                if (stored && stored.body && fresh) {
                    const h = { ...stored.headers };
                    delete h['content-encoding'];
                    delete h['transfer-encoding'];
                    if (stored.resetAt) {
                        const left = Math.max(0, Math.round((stored.resetAt - Date.now()) / 1000));
                        h['retry-after'] = String(left);
                    }
                    h['content-length'] = Buffer.byteLength(stored.body);
                    log(`[req ${reqId}] no upstream answer -> answering with the stored upstream ${stored.status} for model '${modelKey}' instead of 502`);
                    res.writeHead(stored.status, h);
                    res.end(stored.body);
                    return;
                }
                res.writeHead(502, { 'content-type': 'text/plain' });
                res.end('Overflux: request failed and no upstream error was received.');
                return;
            }
            const h = { ...lastUpstreamError.headers };
            delete h['content-encoding'];
            delete h['transfer-encoding'];
            h['content-length'] = Buffer.byteLength(lastUpstreamError.body);
            res.writeHead(lastUpstreamError.status, h);
            res.end(lastUpstreamError.body);
        }

        async function processRequest(useTor = true, maxAttempts = CONFIG.MAX_TOR_ATTEMPTS) {
            attempt++;

            // PATCH #2/F: stop rotating when this request has spent its budget
            if (attempt > 1 && Date.now() - requestStart > CONFIG.REQUEST_BUDGET_MS) {
                log(`[req ${reqId}] time budget ${CONFIG.REQUEST_BUDGET_MS} ms exhausted after ${attempt - 1} attempt(s) -> returning last upstream error`);
                return respondWithStoredError();
            }

            // PATCH #3: in wide mode tor picks any exit from the allowed
            // country set (minus the burned ones); the per-country cursor is
            // only needed by the legacy single-country mode.
            const countryCode = CONFIG.WIDE_EXIT_SET ? 'WIDE' : nextCountry();
            // PATCH #3: the circuit that serves a request can be older than the
            // attempt itself, so currentExitNode() looks at the most recent
            // user circuit instead of a strict time window.

            const nodeLabel = CONFIG.WIDE_EXIT_SET
                ? 'pool=any'
                : `node ${countryCode.toUpperCase()}`;
            log(`[req ${reqId}] request: ${req.method} ${req.url} [model ${modelKey}] (attempt ${attempt}/${maxAttempts}, ${nodeLabel})`);

            const sanitizedHeaders = {};
            for (const key of Object.keys(req.headers)) {
                const lkey = key.toLowerCase();
                if (lkey === 'host' || lkey === 'cookie' || lkey === 'connection' || lkey === 'transfer-encoding') continue;
                sanitizedHeaders[key] = req.headers[key];
            }
            sanitizedHeaders['host'] = CONFIG.TARGET_HOST;
            if (CONFIG.SESSION_HEADERS) {
                sanitizedHeaders['x-opencode-session'] = randomUUID();
                sanitizedHeaders['x-opencode-request'] = randomUUID();
            }
            sanitizedHeaders['content-length'] = bodyBuffer.length;

            let agent = null;
            // PATCH #4: the egress of this attempt.
            //  'warp' order: a WARP channel (one Cloudflare account = one egress
            //  IP) is used first, tor is the fallback;
            //  'tor' order: tor first, WARP only after repeated tor 429s.
            let egressKind = 'tor';
            let egressPort = activeTorPort;
            const warpPort = nextWarpPort();
            const useWarp = warpPort && (
                CONFIG.EGRESS_ORDER === 'warp' || tor429s >= CONFIG.WARP_AFTER_TOR_429S
            );
            if (useWarp && SocksProxyAgent) {
                egressKind = 'warp';
                egressPort = warpPort;
                agent = new SocksProxyAgent(`socks5h://127.0.0.1:${egressPort}`);
                log(`[req ${reqId}] route: warp 127.0.0.1:${egressPort}`);
            } else if (useTor && activeTorPort && SocksProxyAgent) {
                agent = new SocksProxyAgent(`socks5h://127.0.0.1:${activeTorPort}`);
                log(`[req ${reqId}] route: tor 127.0.0.1:${activeTorPort} [${CONFIG.WIDE_EXIT_SET ? 'pool any' : 'exit ' + countryCode.toUpperCase()}]`);
            } else if (CONFIG.ALLOW_DIRECT) {
                warn(`[req ${reqId}] no usable egress -> DIRECT connection (real IP exposed!)`);
            } else {
                // PATCH #4: neither tor nor a healthy WARP channel -> fail
                // closed. Never fall back to the real IP by accident.
                if (!res.headersSent) {
                    res.writeHead(503, { 'content-type': 'text/plain' });
                    res.end('Overflux: no usable egress (tor is down and no healthy WARP channel).');
                }
                log(`[req ${reqId}] no usable egress -> 503 (fail closed)`);
                return;
            }

            // PATCH #4: through a WARP channel the upstream is reached over the
            // account's own IPv6 (unique per account). The TLS SNI and the Host
            // header stay the hostname.
            let connectHost = CONFIG.TARGET_HOST;
            if (egressKind === 'warp' && CONFIG.WARP_IPV6) {
                const v6 = await resolveUpstreamIPv6(egressPort);
                if (v6) {
                    connectHost = v6;
                    log(`[req ${reqId}] warp 127.0.0.1:${egressPort} -> upstream over IPv6 ${v6}`);
                }
            }

            const requestOptions = {
                hostname: connectHost,
                servername: CONFIG.TARGET_HOST,
                port: CONFIG.TARGET_PORT,
                path: req.url,
                method: req.method,
                headers: sanitizedHeaders,
                agent: agent,
                // PATCH #7: no socket idle timeout here. Node's `timeout`
                // option is an INACTIVITY timer on the socket: it fires when
                // no bytes move for that long, which includes the whole
                // pause between the upload of the body and the first byte of
                // the answer. A big session (3.4 MB, ~990 messages) always
                // needs longer than that, so every such request was killed
                // and its (perfectly healthy) WARP channel was parked as
                // "dead" for 15 minutes. The wait is bounded explicitly
                // instead: FIRST_BYTE_TIMEOUT_MS until the first byte of the
                // answer and SILENCE_TIMEOUT_MS between the chunks.
                timeout: CONFIG.SOCKET_TIMEOUT_MS
            };

            // PATCH #8: a WARP attempt gets a shorter headers deadline, so a
            // sick channel is left early and the next channel is tried while
            // the request budget is still there.
            const headersDeadlineMs = egressKind === 'warp' && CONFIG.WARP_HEADERS_TIMEOUT_MS > 0
                ? (CONFIG.HEADERS_TIMEOUT_MS > 0
                    ? Math.min(CONFIG.HEADERS_TIMEOUT_MS, CONFIG.WARP_HEADERS_TIMEOUT_MS)
                    : CONFIG.WARP_HEADERS_TIMEOUT_MS)
                : CONFIG.HEADERS_TIMEOUT_MS;

            const transport = CONFIG.TARGET_SCHEME === 'http' ? http : https;
            // PATCH #7: deadline for the response HEADERS. The socket idle
            // timer is off (see SOCKET_TIMEOUT_MS), so this is what stops a
            // request from hanging forever when the upstream accepts it and
            // then never answers. A timeout here does NOT park the channel.
            let headersTimer = null;
            const proxyReq = transport.request(requestOptions, async (proxyRes) => {
                if (headersTimer) { clearTimeout(headersTimer); headersTimer = null; }
                if (proxyRes.statusCode === 429) {
                    // PATCH #2/E: read the upstream error body on EVERY 429, not
                    // only on the last one — the reason for the limit was invisible.
                    const errChunks = [];
                    await new Promise((resolve) => {
                        proxyRes.on('data', (c) => {
                            if (errChunks.length < 32) errChunks.push(c);
                        });
                        proxyRes.on('end', resolve);
                        proxyRes.on('error', resolve);
                    });
                    const errText = Buffer.concat(errChunks).toString('utf8');
                    lastUpstreamError = { status: proxyRes.statusCode, headers: proxyRes.headers, body: errText };
                    // PATCH #2/H: read the upstream Retry-After so the log can say
                    // WHEN the daily allowance comes back.
                    const raRaw = proxyRes.headers['retry-after'];
                    const raSec = raRaw ? parseInt(raRaw, 10) : NaN;
                    const resetUtc = Number.isFinite(raSec)
                        ? new Date(Date.now() + raSec * 1000).toISOString().slice(11, 16)
                        : '?';
                    const raInfo = Number.isFinite(raSec) ? ` retry-after=${raSec}s (reset ~${resetUtc} UTC)` : '';

                    // PATCH #5: remember the real upstream error of this model
                    // so a later network failure can answer with the truth.
                    // PATCH #7: remember WHEN it happened - an old 429 must not
                    // be replayed as the reason for a fresh network failure
                    // (that is what made a working session report a quota
                    // error that had nothing to do with its own request).
                    lastModelErrors.set(modelKey, {
                        status: proxyRes.statusCode,
                        headers: proxyRes.headers,
                        body: errText,
                        at: Date.now(),
                        resetAt: Number.isFinite(raSec) ? Date.now() + raSec * 1000 : 0
                    });

                    if ((useTor || CONFIG.FORCE_ROTATION) && attempt < maxAttempts) {
                        // PATCH #3: burn the exit that just answered 429 and keep
                        // tor from picking it again — otherwise the same exit IP
                        // (same daily free-message allowance) comes back right
                        // away and every attempt walks into the same wall.
                        if (useTor) {
                            if (egressKind === 'warp') {
                                // PATCH #4: a WARP account has a single egress
                                // IP - park the channel (the ban grows with
                                // every consecutive 429) and use another one.
                                const strikes = (warpStrikes.get(egressPort) || 0) + 1;
                                warpStrikes.set(egressPort, strikes);
                                const ban = Math.min(
                                    CONFIG.WARP_BURN_MS * Math.pow(2, strikes - 1),
                                    6 * 3600 * 1000
                                );
                                warpBurned.set(egressPort, Date.now() + ban);
                                saveWarpState();
                                log(`[req ${reqId}] warp channel 127.0.0.1:${egressPort} burned (429 #${strikes}) -> skipped for ${Math.round(ban / 60000)} min`);
                            } else {
                                tor429s++;
                                // PATCH #3: burn the exit that just answered 429
                                // and keep tor from picking it again — otherwise
                                // the same exit IP (same daily free-message
                                // allowance) comes back right away.
                                const exit = await currentExitNode();
                                if (exit) {
                                    burnExit(exit.fp, exit.nick, CONFIG.BURNED_EXIT_TTL_MS);
                                    log(`[req ${reqId}] exit ${exit.nick} #${exit.fp.slice(0, 8)} burned (429) -> excluded from tor for ${Math.round(CONFIG.BURNED_EXIT_TTL_MS / 3600000)} h`);
                                    await syncExcludedExits();
                                }
                            }
                            if (!CONFIG.WIDE_EXIT_SET) hotCountries.set(countryCode, Date.now() + CONFIG.HOT_EXIT_SKIP_MS);
                        }
                        const where = egressKind === 'warp'
                            ? `warp:${egressPort}`
                            : (CONFIG.WIDE_EXIT_SET ? 'pool-any' : countryCode.toUpperCase());
                        log(`[req ${reqId}] rate-limited (429) on exit ${where} —${raInfo} ${errText.slice(0, 120)}`);
                        if (useTor) {
                            if (CONFIG.WIDE_EXIT_SET) {
                                log(`[req ${reqId}] switching to a fresh exit (burned exits stay excluded)`);
                                await requestNewTorIdentity('WIDE');
                            } else {
                                const nextCc = nextCountry();
                                log(`[req ${reqId}] switching exit node -> {${nextCc.toUpperCase()}}`);
                                await requestNewTorIdentity(nextCc);
                            }
                            await sleep(CONFIG.TOR_RETRY_DELAY_MS);
                        } else {
                            await sleep(50);
                        }
                        return processRequest(useTor, maxAttempts);
                    }

                    log(`[req ${reqId}] response: http 429 (attempt ${attempt}/${maxAttempts})`);

                    // PATCH #2/H: verdict. The upstream always attaches the DAILY
                    // reset time to this error type, so a big Retry-After does
                    // NOT prove the daily quota is spent: the real blocker can
                    // be a rate-limited exit IP. Both cases are worth a retry —
                    // only the log's 200/429 balance tells them apart.
                    if (attempt >= maxAttempts) {
                        const verdict = Number.isFinite(raSec) && raSec > 3600
                            ? `daily-allowance error type (upstream reset ~${resetUtc} UTC) — a fresh exit may still work`
                            : `per-exit rate limit on ${maxAttempts} exits -> retry later, another exit may work`;
                        log(`[req ${reqId}] VERDICT: ${verdict}${raInfo}`);
                    }

                    // every attempt on a fresh exit was rate-limited -> the daily
                    // free-message allowance of THIS model is used up. Pause only
                    // that model: other OpenCode models have their own quotas.
                    // PATCH #7: the allowance is bound to the EXIT IP, not to
                    // the model. A Tor exit that is exhausted says nothing
                    // about the WARP accounts, which have their own IPv6 and
                    // therefore their own daily allowance. Pausing the model
                    // here blocked healthy WARP channels for up to an hour and
                    // made the client report "You've used today's free
                    // messages" for a session whose quota was never touched.
                    // So the model is paused only when no WARP channel is
                    // left - i.e. when there is really nothing else to try.
                    if (attempt >= maxAttempts && !healthyWarpPorts().length) {
                        const prev = quotaState.get(modelKey) || { failures: 0 };
                        // PATCH #5: when the upstream points at the daily reset
                        // the pause ends just before it (max 1 h), so the model
                        // is probed again shortly after the allowance returns.
                        const pauseMs = (Number.isFinite(raSec) && raSec > 3600)
                            ? Math.min(raSec * 1000 - 60000, 3600000)
                            : QUOTA_PAUSE_MS;
                        quotaState.set(modelKey, {
                            pauseUntil: Date.now() + Math.max(pauseMs, 60000),
                            failures: (prev.failures || 0) + 1
                        });
                        log(`[req ${reqId}] all ${attempt} attempts hit 429 and no WARP channel is left -> model '${modelKey}' goes on quota pause for ${Math.round(Math.max(pauseMs, 60000) / 60000)} min`);
                    } else if (attempt >= maxAttempts) {
                        log(`[req ${reqId}] all ${attempt} attempts hit 429 but ${healthyWarpPorts().length} WARP channel(s) still have their own allowance -> the model is NOT paused`);
                    }

                    if (!res.headersSent) {
                        const h = { ...proxyRes.headers };
                        delete h['content-encoding'];
                        delete h['transfer-encoding'];
                        h['content-length'] = Buffer.byteLength(errText);
                        res.writeHead(proxyRes.statusCode, h);
                        res.end(errText);
                    }
                    return;
                }

                log(`[req ${reqId}] response: http ${proxyRes.statusCode}`);

                // a success means the model still has quota AND this exit is clean
                // -> put the country back into rotation
                if (proxyRes.statusCode < 400 && modelKey !== 'unknown') {
                    quotaState.delete(modelKey);
                    if (!CONFIG.WIDE_EXIT_SET) hotCountries.delete(countryCode);
                    // PATCH #4: a working tor attempt clears the 429 counter
                    if (egressKind === 'tor') tor429s = 0;
                    if (egressKind === 'warp' && warpStrikes.has(egressPort)) {
                        warpStrikes.delete(egressPort);
                        saveWarpState();
                    }
                }
                // PATCH #3: an exit that answers 200 again is usable again
                if (proxyRes.statusCode < 400 && useTor) {
                    const exit = await currentExitNode();
                    if (exit && burnedExits.has(exit.fp)) {
                        burnedExits.delete(exit.fp);
                        log(`[req ${reqId}] exit ${exit.nick} #${exit.fp.slice(0, 8)} answered 200 -> back into rotation`);
                        await syncExcludedExits();
                    }
                }

                if (proxyRes.statusCode >= 400) {
                    const errChunks = [];
                    proxyRes.on('data', (c) => errChunks.push(c));
                    proxyRes.on('end', () => {
                        const errText = Buffer.concat(errChunks).toString();
                        log(`[req ${reqId}] error body (${errText.length} bytes): ${errText.slice(0, 250)}`);
                        if (!res.headersSent) {
                            const h = { ...proxyRes.headers };
                            delete h['content-encoding'];
                            delete h['transfer-encoding'];
                            h['content-length'] = Buffer.byteLength(errText);
                            res.writeHead(proxyRes.statusCode, h);
                            res.end(errText);
                        }
                    });
                } else {
                    if (!res.headersSent) res.writeHead(proxyRes.statusCode, proxyRes.headers);
                    // PATCH #6: watchdog of silence - see CONFIG.SILENCE_TIMEOUT_MS.
                    // The upstream may answer the headers and then go quiet; the
                    // client would wait forever. We cut the stream so it gets a
                    // broken connection it can retry instead of hanging.
                    if (CONFIG.SILENCE_TIMEOUT_MS > 0 || CONFIG.FIRST_BYTE_TIMEOUT_MS > 0) {
                        let lastActivity = Date.now();
                        let gotFirstByte = false;
                        const silenceTimer = setInterval(() => {
                            if (res.writableEnded || res.destroyed) { clearInterval(silenceTimer); return; }
                            const limit = gotFirstByte
                                ? CONFIG.SILENCE_TIMEOUT_MS
                                : CONFIG.FIRST_BYTE_TIMEOUT_MS;
                            if (limit > 0 && Date.now() - lastActivity > limit) {
                                log(`[req ${reqId}] silence timeout (${limit} ms without data${gotFirstByte ? ' after the first byte' : ' before the first byte'}) -> cutting the stream`);
                                try { proxyRes.destroy(new Error('upstream silence timeout')); } catch {}
                                try { res.destroy(); } catch {}
                                clearInterval(silenceTimer);
                            }
                        }, 5000);
                        if (silenceTimer.unref) silenceTimer.unref();
                        proxyRes.on('data', () => { gotFirstByte = true; lastActivity = Date.now(); });
                        proxyRes.on('end', () => clearInterval(silenceTimer));
                        proxyRes.on('close', () => clearInterval(silenceTimer));
                        res.on('close', () => clearInterval(silenceTimer));
                    }
                    proxyRes.pipe(res);
                }
            });

            proxyReq.on('timeout', () => {
                proxyReq.destroy(new Error('connection timed out'));
            });

            // PATCH #7: arm the headers deadline. It covers the whole wait
            // for the first response byte (connect + upload + prefill of the
            // context). Measured on the live stand: a 3.4 MB / 990-message
            // session needs 20-60 s before the first byte.
            if (headersDeadlineMs > 0) {
                headersTimer = setTimeout(() => {
                    const tooSlow = egressKind === 'warp';
                    log(`[req ${reqId}] no response headers within ${headersDeadlineMs} ms -> aborting the attempt (${tooSlow ? 'channel too slow, another channel is tried' : 'the channel stays in the pool'})`);
                    try { proxyReq.destroy(new Error(tooSlow ? 'warp channel too slow' : 'no response headers')); } catch (e) {}
                }, headersDeadlineMs);
                if (headersTimer.unref) headersTimer.unref();
            }

            proxyReq.on('error', async (e) => {
                if (res.headersSent) return;
                const msg = e.message.toLowerCase();
                const unusable = msg.includes('socks5 proxy rejected');
                // PATCH #7: a timeout while waiting for the ANSWER is not a
                // broken tunnel - the upstream was simply still thinking.
                // Such a failure must NOT park the WARP channel: the channel
                // is fine and the next request must be able to use it.
                const answeredTooSlow = msg.includes('upstream silence timeout')
                    || msg.includes('no response headers')
                    || msg.includes('channel too slow');
                // PATCH #8: a WARP channel that missed its (short) headers
                // deadline is slow, not broken -> park it for a short time and
                // go to the next channel at once.
                const channelTooSlow = msg.includes('channel too slow');
                if (useTor && attempt < maxAttempts) {
                    netErrors++;
                    log(`[req ${reqId}] network error on exit ${CONFIG.WIDE_EXIT_SET ? 'pool-any' : countryCode.toUpperCase()}: ${msg}`);
                    // PATCH #2/J: any connection-level failure marks that country
                    // as unusable for a while — tor logs "No exits in ExitNodes
                    // seem to be running" for countries without a live exit, and
                    // waiting out the connect timeout for each of them burned
                    // the whole request budget.
                    if (useTor && !CONFIG.WIDE_EXIT_SET) deadCountries.set(countryCode, Date.now() + CONFIG.DEAD_EXIT_SKIP_MS);
                    // PATCH #4: a WARP channel whose tunnel is dead (handshake
                    // with cloudflare fails) must not be used again for a while
                    // PATCH #7: but a slow ANSWER is not a dead tunnel -> only
                    // park the channel when the failure is a real connection
                    // error, and even then for a short time (the healer
                    // restores a channel in about a minute).
                    if (useTor && egressKind === 'warp' && channelTooSlow) {
                        warpDead.set(egressPort, Date.now() + CONFIG.WARP_SLOW_SKIP_MS);
                        saveWarpState();
                        log(`[req ${reqId}] warp channel 127.0.0.1:${egressPort} is slow (no headers in ${CONFIG.WARP_HEADERS_TIMEOUT_MS} ms) -> skipped for ${Math.round(CONFIG.WARP_SLOW_SKIP_MS / 60000)} min`);
                    } else if (useTor && egressKind === 'warp' && !answeredTooSlow) {
                        warpDead.set(egressPort, Date.now() + CONFIG.WARP_DEAD_SKIP_MS);
                        saveWarpState();
                        log(`[req ${reqId}] warp channel 127.0.0.1:${egressPort} is dead (${msg}) -> skipped for ${Math.round(CONFIG.WARP_DEAD_SKIP_MS / 60000)} min`);
                    }
                    // PATCH #3: a dead exit is excluded too, so the next attempt
                    // does not pick the same node again
                    if (useTor && !answeredTooSlow) {
                        const deadExit = await currentExitNode();
                        if (deadExit) {
                            burnExit(deadExit.fp, deadExit.nick, CONFIG.DEAD_EXIT_SKIP_MS);
                            log(`[req ${reqId}] exit ${deadExit.nick} #${deadExit.fp.slice(0, 8)} marked dead (${msg}) -> excluded for ${Math.round(CONFIG.DEAD_EXIT_SKIP_MS / 60000)} min`);
                            await syncExcludedExits();
                        }
                    }
                    if (egressKind !== 'warp') {
                        if (netErrors >= 2) {
                            // two network failures in a row -> the pinned country is
                            // probably unreachable; drop the restriction entirely
                            log(`[req ${reqId}] two network errors in a row -> clearing the ExitNodes restriction`);
                            await requestNewTorIdentity(null, true);
                        }
                        if (CONFIG.WIDE_EXIT_SET) {
                            await requestNewTorIdentity('WIDE');
                        } else {
                            const nextCc = nextCountry();
                            await requestNewTorIdentity(nextCc);
                        }
                        await sleep(unusable ? 500 : CONFIG.TOR_RETRY_DELAY_MS);
                    } else {
                        // a WARP failure needs no tor rotation: go to the next channel
                        await sleep(500);
                    }
                    return processRequest(useTor, maxAttempts);
                }

                log(`[req ${reqId}] network error (final): ${msg}`);
                // PATCH #2/F: prefer the upstream's own error over a 502
                if (lastUpstreamError) {
                    log(`[req ${reqId}] answering with the stored upstream error (${lastUpstreamError.status}) instead of 502`);
                    return respondWithStoredError();
                }
                if (!res.headersSent) {
                    res.writeHead(502, { 'content-type': 'text/plain' });
                    res.end(`Overflux Proxy Error: ${e.message}`);
                }
            });

            proxyReq.write(bodyBuffer);
            proxyReq.end();
        }

        if (!activeTorPort && !healthyWarpPorts().length && !CONFIG.ALLOW_DIRECT) {
            log(`[req ${reqId}] Tor unavailable and fail-closed mode is on -> 503`);
            res.writeHead(503, { 'content-type': 'text/plain' });
            res.end('Overflux: Tor is not running. Start the Tor service (start.ps1) and retry.');
            return;
        }

        // Per-model quota state.
        // PATCH #5: SOFT pause. When a model is on quota pause the request gets
        // exactly ONE probe attempt straight to the API (no rotation): the client
        // sees the real upstream error ("You've used today's free messages, they
        // reset at 03:00") instead of a 502 or a two-minute hang, and the
        // session revives by itself the moment the allowance returns. A hard
        // pause (instant 429 without touching the API) used to freeze the
        // session for the whole pause window.
        const qState = quotaState.get(modelKey);
        const paused = !!(qState && qState.pauseUntil > Date.now());
        const maxAttempts = paused ? 1 : CONFIG.MAX_TOR_ATTEMPTS;
        if (paused) {
            const mins = Math.ceil((qState.pauseUntil - Date.now()) / 60000);
            log(`[req ${reqId}] model '${modelKey}' is on quota pause (${mins} min) -> one probe attempt, the real upstream error is passed through`);
        }
        // drop stale entries so the map cannot grow without bound
        if (quotaState.size > 50) {
            for (const [k, v] of quotaState) if (v.pauseUntil <= Date.now()) quotaState.delete(k);
        }

        processRequest(Boolean(activeTorPort) && !CONFIG.FORCE_DIRECT, maxAttempts);
    });
});

server.on('error', (e) => {
    if (e.code === 'EADDRINUSE') {
        err(`port ${CONFIG.PORT} is already in use. Stop the other instance or set PORT differently.`);
    } else {
        err(`server error: ${e.message}`);
    }
    process.exit(1);
});

/** Disabled by default: upstream version writes ~/.config/opencode/opencode.jsonc
 *  with "http.proxy" — invalid for opencode v2 and it would shadow the real config. */
function autoConfigureOpenCode() {
    if (!CONFIG.AUTOCONFIG) {
        log('auto-configure of opencode config is disabled (use the local enable/disable scripts)');
        return;
    }
    try {
        const userHome = process.env.USERPROFILE || process.env.HOME || '';
        if (!userHome) return;

        const configDir = path.join(userHome, '.config', 'opencode');
        const configFile = path.join(configDir, 'opencode.jsonc');
        if (!fs.existsSync(configDir)) fs.mkdirSync(configDir, { recursive: true });

        const proxyUrl = `http://${CONFIG.HOST}:${CONFIG.PORT}`;
        if (!fs.existsSync(configFile)) {
            fs.writeFileSync(configFile, `{\n  "$schema": "https://opencode.ai/config.json",\n  "http.proxy": "${proxyUrl}"\n}\n`, 'utf8');
            log(`auto-configured opencode config -> ${proxyUrl}`);
        } else {
            let content = fs.readFileSync(configFile, 'utf8');
            if (!content.includes(proxyUrl)) {
                if (content.includes('"http.proxy"')) {
                    content = content.replace(/"http\.proxy"\s*:\s*"[^"]*"/, `"http.proxy": "${proxyUrl}"`);
                } else {
                    content = content.replace(/\{/, `{\n  "http.proxy": "${proxyUrl}",`);
                }
                fs.writeFileSync(configFile, content, 'utf8');
                log(`updated opencode proxy config -> ${proxyUrl}`);
            }
        }
    } catch (e) {
        warn(`auto-configure failed: ${e.message}`);
    }
}

async function init() {
    openLogFile();
    log('overflux initializing...');
    log(`target: https://${CONFIG.TARGET_HOST}:${CONFIG.TARGET_PORT} | direct-fallback allowed: ${CONFIG.ALLOW_DIRECT}`);
    log(`rotation: up to ${CONFIG.MAX_TOR_ATTEMPTS} attempts over ${CONFIG.COUNTRY_NODES.length} countries${CONFIG.WIDE_EXIT_SET ? ' (wide pool, burned exits excluded)' : ''} | retry delay ${CONFIG.TOR_RETRY_DELAY_MS} ms | connect timeout ${CONFIG.CONNECT_TIMEOUT_MS} ms | quota pause ${Math.round(CONFIG.QUOTA_PAUSE_MS / 60000)} min`);
    // PATCH #7: the effective deadlines are logged, so the running process can
    // be checked from the log alone (a stale 15 s socket idle timer was the
    // root cause of the bogus "You've used today's free messages").
    log(`timeouts: socket idle ${CONFIG.SOCKET_TIMEOUT_MS} ms (0 = off) | headers ${CONFIG.HEADERS_TIMEOUT_MS} ms | first byte ${CONFIG.FIRST_BYTE_TIMEOUT_MS} ms | silence ${CONFIG.SILENCE_TIMEOUT_MS} ms | dead-channel park ${CONFIG.WARP_DEAD_SKIP_MS} ms | stored-error TTL ${CONFIG.STORED_ERROR_MAX_AGE_MS} ms | request budget ${CONFIG.REQUEST_BUDGET_MS} ms`);
    autoConfigureOpenCode();
    await ensureTorInstalled();
    await detectTorServices();
    loadBurnedExits();
    // PATCH #8: restore the WARP state (bans and dead channels) after a restart
    loadWarpState();
    if (activeTorPort) {
        // PATCH #3: the exit policy is the whole allowed country set (minus
        // the burned exits). A stale single-country pin from an earlier run is
        // replaced by it — a stale pin can also block circuit building.
        await requestNewTorIdentity(CONFIG.WIDE_EXIT_SET ? 'WIDE' : null, !CONFIG.WIDE_EXIT_SET);
        log(CONFIG.WIDE_EXIT_SET
            ? 'exit policy: any exit (no country pin), burned exits excluded'
            : 'cleared any stale ExitNodes restriction');
        if (CONFIG.WIDE_EXIT_SET && burnedExits.size) await syncExcludedExits();
    }
    setInterval(detectTorServices, 5000);

    server.listen(CONFIG.PORT, CONFIG.HOST, () => {
        log(`listening on http://${CONFIG.HOST}:${CONFIG.PORT} -> https://${CONFIG.TARGET_HOST}`);
        log(`tor: ${activeTorPort ? '127.0.0.1:' + activeTorPort : 'NOT CONNECTED'}`);
    });
}

init();
