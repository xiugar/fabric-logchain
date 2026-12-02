#!/usr/bin/env node
// Live monitor for the net3 Fabric network. No dependencies.
//   node server.js            -> http://127.0.0.1:7777
// Env: PORT, CHANNEL (logchannel), CHAINCODE (auto: prefers logcc)
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFile, spawn } = require('node:child_process');

const ROOT = path.join(os.homedir(), 'fabric-log');
const NET = path.join(ROOT, 'net3/organizations/peerOrganizations');
const BIN = path.join(ROOT, 'fabric-samples/bin');
const CFG = path.join(ROOT, 'fabric-samples/config');
const PORT = Number(process.env.PORT || 7777);
const CHANNEL = process.env.CHANNEL || 'logchannel';
const CC_FIXED = !!process.env.CHAINCODE;
let CC = process.env.CHAINCODE || null; // auto-detected from the committed definitions when unset
const SHIPPER = path.join(ROOT, 'shipper');

// org folders are named org1.<domain>; pick up whatever domain the network was built with
const DOMAIN = process.env.DOMAIN || (() => {
  try {
    const d = fs.readdirSync(NET).find((f) => /^org1\./.test(f));
    if (d) return d.replace(/^org1\./, '');
  } catch {}
  return 'example.com';
})();

const ORGS = [1, 2, 3].map((n) => ({
  n,
  msp: `Org${n}MSP`,
  dir: `${NET}/org${n}.${DOMAIN}`,
  peer: `peer0.org${n}.${DOMAIN}`,
  orderer: `orderer${n}.org${n}.${DOMAIN}`,
  peerPort: [7051, 9051, 11051][n - 1],
  adminPort: 6053 + n * 1000,
  couchPort: [5984, 7984, 9984][n - 1],
}));

// Every peer we watch. Org1 has a backup peer (net3+); key '1b' keeps the peer0 keys ('1','2','3') unchanged.
const PEERS = [
  ...ORGS.map((o) => ({ key: String(o.n), org: o, host: o.peer, port: o.peerPort, couchPort: o.couchPort, role: 'primary' })),
  { key: '1b', org: ORGS[0], host: `peer1.org1.${DOMAIN}`, port: 8051, couchPort: 8984, role: 'backup' },
];
const peerEnvOf = (p) => ({ ...peerEnv(p.org), CORE_PEER_ADDRESS: `localhost:${p.port}` });
const up = (p) => !!(state.peers[p.key] && state.peers[p.key].ok);

const stripAnsi = (s) => s.replace(/\x1b\[[0-9;]*m/g, '');
const now = () => new Date().toISOString();

function run(cmd, args, env = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, {
      env: { ...process.env, PATH: `${BIN}:${process.env.PATH}`, ...env },
      timeout: 8000, maxBuffer: 8 << 20,
    }, (err, out, errOut) => resolve({ ok: !err, out: String(out), err: stripAnsi(String(errOut)) }));
  });
}

const peerEnv = (o) => ({
  FABRIC_CFG_PATH: CFG,
  FABRIC_LOGGING_SPEC: 'ERROR',
  CORE_PEER_TLS_ENABLED: 'true',
  CORE_PEER_LOCALMSPID: o.msp,
  CORE_PEER_ADDRESS: `localhost:${o.peerPort}`,
  CORE_PEER_TLS_ROOTCERT_FILE: `${o.dir}/tlsca/tlsca.org${o.n}.${DOMAIN}-cert.pem`,
  CORE_PEER_MSPCONFIGPATH: `${o.dir}/users/Admin@org${o.n}.${DOMAIN}/msp`,
});

function tryJSON(s) { try { return JSON.parse(s); } catch { return null; } }

// ---------- state ----------
const state = {
  channel: CHANNEL, chaincode: CC, domain: DOMAIN,
  peerList: PEERS.map((p) => ({ key: p.key, host: p.host, n: p.org.n, port: p.port, role: p.role })), startedAt: now(), updatedAt: null,
  containers: [], leader: null,
  peers: {}, orderers: {}, installed: {}, approved: {}, committed: null, definitions: [],
  world: {}, history: [], events: [],
  pipeline: { streams: [], reports: [] },
  perf: { tps: 0, p50: null, p95: null, max: null, endorseAvg: null, commitAvg: null, ok: 0, failed: 0, lastErr: null, series: [], blockCommit: {}, stats: [] },
  proofs: [],
};

function event(level, text) {
  state.events.unshift({ ts: now(), level, text });
  state.events.length = Math.min(state.events.length, 200);
  broadcast();
}

// ---------- pollers ----------
async function pollContainers() {
  const r = await run('docker', ['ps', '-a', '--format', '{{json .}}']);
  if (!r.ok) return;
  const list = r.out.trim().split('\n').map(tryJSON).filter(Boolean)
    .filter((c) => /fabric_test/.test(c.Networks) || c.Names.includes(DOMAIN) || /^ca_org|^couchdb|^dev-peer/.test(c.Names))
    .map((c) => ({ name: c.Names, state: c.State, status: c.Status, image: c.Image }))
    .sort((a, b) => (a.state !== 'running') - (b.state !== 'running') || a.name.localeCompare(b.name));
  const prev = new Map(state.containers.map((c) => [c.name, c.state]));
  if (state.updatedAt) {
    for (const c of list) {
      if (!prev.has(c.name)) event('info', `container ${c.name} appeared (${c.state})`);
      else if (prev.get(c.name) !== c.state) event(c.state === 'running' ? 'ok' : 'warn', `${c.name}: ${prev.get(c.name)} → ${c.state}`);
    }
    for (const name of prev.keys()) if (!list.find((c) => c.name === name)) event('warn', `container ${name} removed`);
  }
  state.containers = list;
}

async function pollPeer(p) {
  const o = { n: p.key, peer: p.host };
  const r = await run('peer', ['channel', 'getinfo', '-c', CHANNEL], peerEnvOf(p));
  const m = (r.out + r.err).match(/Blockchain info: (\{.*\})/);
  const info = m && tryJSON(m[1]);
  const prev = state.peers[o.n];
  state.peers[o.n] = info
    ? { ok: true, height: info.height, hash: Buffer.from(info.currentBlockHash, 'base64').toString('hex') }
    : { ok: false, error: (r.err.trim().split('\n').pop() || 'unreachable').slice(0, 160) };
  if (prev && prev.ok !== state.peers[o.n].ok)
    event(state.peers[o.n].ok ? 'ok' : 'error', `${o.peer} ${state.peers[o.n].ok ? 'is reachable again' : 'is unreachable'}`);
}

async function pollOrderer(o) {
  const tls = `${o.dir}/orderers/${o.orderer}/tls`;
  const r = await run('osnadmin', ['channel', 'list', '-c', CHANNEL, '-o', `localhost:${o.adminPort}`,
    '--ca-file', `${o.dir}/tlsca/tlsca.org${o.n}.${DOMAIN}-cert.pem`,
    '--client-cert', `${tls}/server.crt`, '--client-key', `${tls}/server.key`]);
  const j = tryJSON(r.out.slice(r.out.indexOf('{')));
  const prev = state.orderers[o.n];
  state.orderers[o.n] = j && j.name
    ? { ok: true, height: j.height, status: j.status, relation: j.consensusRelation }
    : { ok: false, error: (r.err.trim().split('\n').pop() || r.out.trim().split('\n')[0] || 'unreachable').slice(0, 160) };
  if (prev && prev.ok !== state.orderers[o.n].ok)
    event(state.orderers[o.n].ok ? 'ok' : 'error', `${o.orderer} ${state.orderers[o.n].ok ? 'is reachable again' : 'is unreachable'}`);
}

async function pollChaincode() {
  // every committed definition on the channel; follow the first one unless CHAINCODE is set
  const askEnv = peerEnvOf(PEERS.find(up) || PEERS[0]);   // any reachable peer can answer channel-level questions
  const all = await run('peer', ['lifecycle', 'chaincode', 'querycommitted', '-C', CHANNEL, '--output', 'json'], askEnv);
  const defs = (tryJSON(all.out) || {}).chaincode_definitions || [];
  state.definitions = defs.map((d) => ({ name: d.name, version: d.version, sequence: d.sequence }));
  if (!CC_FIXED) {
    const pick = (defs.find((d) => d.name === 'logcc') || defs[0] || {}).name || 'logcc';
    if (pick !== CC) {
      CC = pick; state.chaincode = CC;
      state.world = {}; state.committed = null; state.approved = {};
      event('info', `following chaincode ${CC} on ${CHANNEL}`);
    }
  }
  await Promise.all(ORGS.map(async (o) => {
    // approvals belong to the org: ask whichever of its peers is reachable
    const orgPeer = PEERS.find((p) => p.org.n === o.n && up(p)) || PEERS.find((p) => p.org.n === o.n);
    const ap = await run('peer', ['lifecycle', 'chaincode', 'queryapproved', '-C', CHANNEL, '-n', CC, '--output', 'json'], peerEnvOf(orgPeer));
    const aj = tryJSON(ap.out);
    const appr = aj ? { sequence: aj.sequence, version: aj.version } : null;
    const prevA = state.approved[o.n];
    if (appr && (!prevA || prevA.sequence !== appr.sequence) && state.updatedAt)
      event('ok', `${o.msp} approved ${CC} v${appr.version} seq ${appr.sequence}`);
    state.approved[o.n] = appr;
  }));
  // installed packages are per peer
  await Promise.all(PEERS.map(async (p) => {
    const inst = await run('peer', ['lifecycle', 'chaincode', 'queryinstalled', '--output', 'json'], peerEnvOf(p));
    const ij = tryJSON(inst.out);
    const labels = ij ? (ij.installed_chaincodes || []).map((c) => c.label) : null;
    const prevI = state.installed[p.key];
    if (prevI && labels) for (const l of labels) if (!prevI.includes(l)) event('ok', `${p.host}: chaincode ${l} installed`);
    if (labels) state.installed[p.key] = labels;
  }));
  const c = await run('peer', ['lifecycle', 'chaincode', 'querycommitted', '-C', CHANNEL, '-n', CC, '--output', 'json'], askEnv);
  const cj = tryJSON(c.out);
  const committed = cj ? { version: cj.version, sequence: cj.sequence, approvals: cj.approvals || {} } : null;
  if (committed && (!state.committed || state.committed.sequence !== committed.sequence) && state.updatedAt)
    event('ok', `${CC} v${committed.version} (seq ${committed.sequence}) committed on ${CHANNEL}`);
  state.committed = committed;
}

// Read the chaincode's world state from each org's CouchDB. For each key keep Fabric's
// ~version (block:tx of the last write, identical on every honest peer) and a hash of the
// content, so a direct edit to one CouchDB shows up even though ~version did not change.
const MAX_KEYS = 5000;
async function pollWorld(p) {
  const o = { n: p.key, couchPort: p.couchPort };
  if (!CC) return;
  const url = `http://127.0.0.1:${o.couchPort}/${CHANNEL}_${CC}/_all_docs?include_docs=true&limit=${MAX_KEYS}`;
  try {
    const res = await fetch(url, { headers: { Authorization: 'Basic ' + Buffer.from('admin:adminpw').toString('base64') }, signal: AbortSignal.timeout(3000) });
    if (res.status === 404) { state.world[o.n] = { total: 0, keys: {} }; return; }
    const j = await res.json();
    const keys = {};
    for (const row of j.rows || []) {
      if (!row.doc) continue;
      const { _id, _rev, '~version': ver, ...value } = row.doc;
      const body = JSON.stringify(value);
      keys[_id] = {
        ver: ver || '',
        h: require('node:crypto').createHash('sha256').update(body).digest('hex').slice(0, 12),
        preview: body.length > 140 ? body.slice(0, 140) + '…' : body,
      };
    }
    state.world[o.n] = { total: j.total_rows ?? Object.keys(keys).length, keys };
  } catch { state.world[o.n] = null; }
}

let lastDivergence = '';
function checkDivergence() {
  // A stopped peer's CouchDB is simply behind, not tampered with: compare only peers that are up.
  const live = PEERS.filter(up);
  const ids = new Set(live.flatMap((p) => Object.keys((state.world[p.key] || {}).keys || {})));
  const bad = [];
  for (const id of ids) {
    const vals = live.map((p) => state.world[p.key] && state.world[p.key].keys[id]);
    if (vals.some((v) => !v) || new Set(vals.map((v) => v.ver + ':' + v.h)).size > 1) bad.push(id);
  }
  state.diverged = bad;
  const key = bad.join(',');
  if (key !== lastDivergence) {
    if (bad.length) event('error', `world state differs between peers for ${bad.length} key(s): ${bad.slice(0, 5).join(', ')}`);
    else if (lastDivergence) event('ok', 'world state agrees across all peers again');
    lastDivergence = key;
  }
}

// ---------- log pipeline: shipper progress, per-tx metrics, verify reports ----------
const metrics = [];            // last few thousand transactions written by shipper.js
let metricsOffset = 0;
function readMetrics() {
  const f = path.join(SHIPPER, 'metrics.jsonl');
  let size;
  try { size = fs.statSync(f).size; } catch { return; }
  if (size < metricsOffset) { metricsOffset = 0; metrics.length = 0; }   // file was reset
  if (size === metricsOffset) return;
  const fd = fs.openSync(f, 'r');
  const buf = Buffer.alloc(size - metricsOffset);
  fs.readSync(fd, buf, 0, buf.length, metricsOffset);
  fs.closeSync(fd);
  const text = buf.toString('utf8');
  const end = text.lastIndexOf('\n') + 1;            // only complete lines
  metricsOffset += Buffer.byteLength(text.slice(0, end));
  for (const l of text.slice(0, end).split('\n')) {
    const m = tryJSON(l);
    if (!m) continue;
    metrics.push(m);
    if (!m.ok) event('error', `shipper: ${m.id} failed${m.err ? ': ' + m.err : m.code !== undefined ? ' (validation code ' + m.code + ')' : ''}`);
  }
  if (metrics.length > 5000) metrics.splice(0, metrics.length - 5000);
}

const pct = (arr, p) => arr.length ? arr[Math.min(arr.length - 1, Math.floor(p * arr.length))] : null;
const avg = (arr) => arr.length ? Math.round(arr.reduce((a, b) => a + b, 0) / arr.length) : null;

function pollPerf() {
  readMetrics();
  const t = Date.now();
  const win = metrics.filter((m) => m.t > t - 60000);
  const okWin = win.filter((m) => m.ok);
  const lat = okWin.map((m) => m.ms).sort((a, b) => a - b);
  const p = state.perf;
  p.tps = +(okWin.length / 60).toFixed(2);
  p.p50 = pct(lat, 0.5); p.p95 = pct(lat, 0.95); p.max = lat.length ? lat[lat.length - 1] : null;
  p.endorseAvg = avg(okWin.map((m) => m.endorseMs).filter(Number.isFinite));
  p.commitAvg = avg(okWin.map((m) => m.commitMs).filter(Number.isFinite));
  p.ok = metrics.filter((m) => m.ok).length;
  p.failed = metrics.filter((m) => !m.ok).length;
  const lastBad = [...metrics].reverse().find((m) => !m.ok);
  p.lastErr = lastBad ? { t: lastBad.t, id: lastBad.id, err: lastBad.err || `validation code ${lastBad.code}` } : null;
  // 10 s buckets for the throughput chart
  const recent = metrics.filter((m) => m.ok && m.t > t - 10000);
  p.series.push({ t, tps: +(recent.length / 10).toFixed(2), p95: pct(recent.map((m) => m.ms).sort((a, b) => a - b), 0.95) });
  if (p.series.length > 300) p.series.shift();
}

function countLines(file) {
  try {
    const b = fs.readFileSync(file);
    let n = 0;
    for (let i = 0; i < b.length; i++) if (b[i] === 10) n++;
    return n;
  } catch { return null; }
}

// Every "<file>.<source>.shipped" next to a log file is one stream the shipper handles.
function walkShipped(dir, depth = 0, out = []) {
  let entries;
  try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isDirectory() && depth < 2 && e.name !== 'node_modules' && e.name !== 'reports') walkShipped(full, depth + 1, out);
    else if (e.isFile() && e.name.endsWith('.shipped')) out.push(full);
  }
  return out;
}

// World-state keys from the reachable peer that has the most records.
function freshestKeys() {
  let best = {};
  for (const p of PEERS.filter(up)) {
    const k = (state.world[p.key] || {}).keys || {};
    if (Object.keys(k).length > Object.keys(best).length) best = k;
  }
  return best;
}

function pollPipeline() {
  const reports = {};
  try {
    for (const f of fs.readdirSync(path.join(SHIPPER, 'reports'))) {
      const r = tryJSON(fs.readFileSync(path.join(SHIPPER, 'reports', f), 'utf8'));
      if (r && r.source) reports[r.source] = r;
    }
  } catch {}
  const prevReports = new Map(state.pipeline.reports.map((r) => [r.source, r.t]));
  for (const r of Object.values(reports)) {
    if (state.updatedAt && prevReports.get(r.source) !== r.t) {
      if (r.valid) event('ok', `verify ${r.source}: all ${r.lines} lines match the ledger`);
      else event('error', `verify ${r.source}: ${r.tampered.length} tampered, ${r.missing.length} missing, ${r.deleted.length} deleted line(s)`);
    }
  }
  state.pipeline.reports = Object.values(reports);

  const keys = freshestKeys();
  state.pipeline.streams = walkShipped(SHIPPER).map((f) => {
    const base = f.slice(0, -'.shipped'.length);
    const source = base.slice(base.lastIndexOf('.') + 1);
    const file = base.slice(0, base.lastIndexOf('.'));
    const shipped = Number(fs.readFileSync(f, 'utf8')) || 0;
    const lines = countLines(file);
    const lineKey = new RegExp('^' + source.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '-\\d{6}$');   // shipper IDs: <source>-<6 digit line number>
    const onChain = Object.keys(keys).filter((k) => lineKey.test(k)).length;
    const mine = metrics.filter((m) => m.source === source);
    const lastTx = mine.length ? mine[mine.length - 1].t : null;
    let fileMtime = null;
    try { fileMtime = fs.statSync(file).mtimeMs; } catch {}
    return {
      source, file: path.relative(ROOT, file), lines, shipped, onChain,
      backlog: lines === null ? null : Math.max(0, lines - shipped),
      lastTx, fileMtime,
      active: !!lastTx && Date.now() - lastTx < 10000,
      growing: !!fileMtime && Date.now() - fileMtime < 10000,
      report: reports[source] || null,
    };
  });
}

// CPU / memory per container (docker stats takes ~2 s, so it runs on its own timer)
let statsBusy = false;
async function pollStats() {
  if (statsBusy) return; statsBusy = true;
  try {
    const r = await run('docker', ['stats', '--no-stream', '--format', '{{json .}}']);
    if (!r.ok) return;
    state.perf.stats = r.out.trim().split('\n').map(tryJSON).filter(Boolean)
      .filter((c) => c.Name.includes(DOMAIN) || /^ca_org|^couchdb|^dev-peer/.test(c.Name))
      .map((c) => ({
        name: c.Name.replace(/^dev-(peer\d\.org\d)\.[^-]+-([^_]+)_.*$/, 'cc:$2@$1'),
        cpu: parseFloat(c.CPUPerc) || 0, mem: c.MemUsage.split(' / ')[0], memPct: parseFloat(c.MemPerc) || 0,
        net: c.NetIO, disk: c.BlockIO,
      }))
      .sort((a, b) => b.cpu - a.cpu);
  } finally { statsBusy = false; }
}

// ---------- proof checks: each one is a claim we can show is true right now ----------
function buildProofs() {
  const P = [];
  const add = (ok, title, detail) => P.push({ ok, title, detail });
  const live = PEERS.filter(up), down = PEERS.filter((p) => !up(p));
  const orgsCovered = ORGS.every((o) => live.some((p) => p.org.n === o.n));
  const same = live.length > 0 && new Set(live.map((p) => state.peers[p.key].height + ':' + state.peers[p.key].hash)).size === 1;
  const first = live[0] && state.peers[live[0].key];
  add(same && orgsCovered, 'All 3 orgs hold the same ledger',
    !live.length ? 'no peer reachable'
      : !orgsCovered ? `an org has no reachable peer (${down.map((p) => p.host).join(', ')} down)`
      : same ? `height ${first.height}, block ${first.hash.slice(0, 16)}… on ${live.length} of ${PEERS.length} peers${down.length ? ' (' + down.map((p) => p.host.split('.').slice(0, 2).join('.')).join(', ') + ' down)' : ''}`
      : 'peers report different heights or block hashes');
  // net3+: the company's way in survives the loss of one of its peers
  const org1 = PEERS.filter((p) => p.org.n === 1), org1Up = org1.filter(up);
  add(org1Up.length > 0, 'Org1 can still write logs (peer fallback)',
    org1Up.length === org1.length ? 'peer0.org1 serving, peer1.org1 ready as backup'
      : org1Up.length ? `${org1.find((p) => !up(p)).host.split('.').slice(0, 2).join('.')} is DOWN - clients are using ${org1Up[0].host.split('.').slice(0, 2).join('.')}`
      : 'both Org1 peers are down: no new logs can be written');
  const ords = ORGS.map((o) => state.orderers[o.n]).filter((o) => o && o.ok);
  add(ords.length >= 2, 'Raft ordering has quorum', `${ords.length}/3 orderers active, leader ${state.leader ? 'orderer' + state.leader : 'unknown'}`);
  const c = state.committed;
  const appr = c ? Object.values(c.approvals).filter(Boolean).length : 0;
  add(!!c, `${CC} is live on ${CHANNEL}`, c ? `v${c.version} seq ${c.sequence}, approved by ${appr}/3 orgs` : 'not committed yet');
  const div = state.diverged || [];
  const nKeys = Object.keys(freshestKeys()).length;
  add(!div.length && nKeys > 0, `World state is identical in all ${live.length} live CouchDBs`,
    div.length ? `${div.length} key(s) differ: ${div.slice(0, 3).join(', ')}` : nKeys ? `${nKeys} records compared, all match` : 'no records yet');
  for (const s of state.pipeline.streams) {
    const caught = s.onChain >= s.shipped;
    add(caught && s.shipped > 0, `${s.source}: every shipped line is on-chain`, `${s.shipped} shipped, ${s.onChain} on the ledger, ${s.backlog ?? '?'} waiting in ${s.file}`);
  }
  for (const r of state.pipeline.reports) {
    const when = new Date(r.t).toLocaleTimeString([], { hour12: false });
    add(r.valid, `${r.source}: log file matches the ledger`,
      r.valid ? `${r.ok}/${r.lines} lines verified at ${when}`
        : `TAMPER DETECTED at ${when}: lines ${[...r.tampered, ...r.missing, ...r.deleted].slice(0, 8).join(', ')}`);
  }
  state.proofs = P;
}

let fastBusy = false;
async function fastTick() {
  if (fastBusy) return; fastBusy = true;
  try {
    await Promise.all([pollContainers(), ...PEERS.map(pollPeer), ...ORGS.map(pollOrderer), ...PEERS.map(pollWorld)]);
    checkDivergence();
    pollPerf(); pollPipeline(); buildProofs();
    const heights = PEERS.map((p) => (state.peers[p.key] && state.peers[p.key].height) || 0);
    state.history.push({ t: Date.now(), h: Math.max(...heights) });
    if (state.history.length > 300) state.history.shift();
    state.updatedAt = state.updatedAt || now();
    state.updatedAt = now();
    broadcast();
  } finally { fastBusy = false; }
}

let slowBusy = false;
async function slowTick() {
  if (slowBusy) return; slowBusy = true;
  try { await pollChaincode(); broadcast(); } finally { slowBusy = false; }
}

// ---------- log streams ----------
function follow(name, onLine) {
  const p = spawn('docker', ['logs', '-f', '--tail', '0', name]);
  let buf = '';
  const feed = (d) => {
    buf += d.toString();
    const lines = buf.split('\n'); buf = lines.pop();
    for (const l of lines) onLine(stripAnsi(l));
  };
  p.stdout.on('data', feed); p.stderr.on('data', feed);
  p.on('exit', () => setTimeout(() => follow(name, onLine), 3000));
}

for (const p of PEERS) {
  const o = { n: p.key, peer: p.host };
  follow(o.peer, (l) => {
    let m;
    if ((m = l.match(/\[(\S+)\] Committed block \[(\d+)\] with (\d+) transaction\(s\)(?: in (\d+)ms)?/))) {
      event('block', `${o.peer} committed block ${m[2]} (${m[3]} tx${m[4] ? ', ' + m[4] + ' ms' : ''}) on ${m[1]}`);
      if (m[4]) {
        const bc = (state.perf.blockCommit[o.n] ||= []);
        bc.push({ t: Date.now(), block: Number(m[2]), tx: Number(m[3]), ms: Number(m[4]) });
        if (bc.length > 50) bc.shift();
      }
    }
    else if ((m = l.match(/(MVCC_READ_CONFLICT|ENDORSEMENT_POLICY_FAILURE|PHANTOM_READ_CONFLICT|BAD_[A-Z_]+)/)))
      event('warn', `${o.peer}: transaction invalidated (${m[1]})`);
    else if (/ERRO|PANI/.test(l) && !/deliver|gossip/i.test(l))
      event('error', `${o.peer}: ${l.replace(/^.*?(ERRO|PANI)\s*/, '').slice(0, 200)}`);
  });
}
for (const o of ORGS) {
  follow(o.orderer, (l) => {
    let m;
    if ((m = l.match(/Raft leader changed: (\d+) -> (\d+)/))) {
      const id = Number(m[2]);
      if (state.leader !== id) {
        state.leader = id;
        event(id ? 'warn' : 'error', id ? `Raft leader is now orderer${id}` : 'Raft has no leader');
      }
    } else if ((m = l.match(/Writing block \[(\d+)\].*channel=?(\S*)/)) && state.leader === o.n) {
      event('block', `orderer${o.n} (leader) cut block ${m[1]}`);
    }
  });
}

async function initLeader() {
  for (const o of ORGS) {
    const r = await run('sh', ['-c', `docker logs ${o.orderer} 2>&1 | grep 'Raft leader changed' | tail -1`]);
    const m = stripAnsi(r.out).match(/-> (\d+)/);
    if (m) { state.leader = Number(m[1]); return; }
  }
}

// ---------- http + SSE ----------
const clients = new Set();
let pending = null;
function broadcast() {
  if (pending) return;
  pending = setTimeout(() => {
    pending = null;
    const msg = `data: ${JSON.stringify(state)}\n\n`;
    for (const res of clients) res.write(msg);
  }, 150);
}

const page = path.join(__dirname, 'index.html');

// Plain-text snapshot for screenshots / thesis evidence: http://127.0.0.1:7777/report
function reportText() {
  const p = state.perf, L = [];
  L.push(`net3 proof report — ${now()}`, `channel ${CHANNEL} · chaincode ${CC} · domain ${DOMAIN}`, '');
  L.push('PROOF CHECKS');
  for (const x of state.proofs) L.push(`  [${x.ok ? 'PASS' : 'FAIL'}] ${x.title} — ${x.detail}`);
  L.push('', 'LEDGER');
  for (const p of PEERS) { const s = state.peers[p.key] || {}; L.push(`  ${p.host.padEnd(24)} height ${s.height ?? '-'}  block ${s.hash || s.error || '-'}`); }
  for (const o of ORGS) { const s = state.orderers[o.n] || {}; L.push(`  ${o.orderer.padEnd(24)} height ${s.height ?? '-'}  ${s.status || s.error || ''}${state.leader === o.n ? '  (leader)' : ''}`); }
  L.push('', 'PERFORMANCE (last 60 s)');
  L.push(`  throughput ${p.tps} tx/s · latency p50 ${p.p50 ?? '-'} ms, p95 ${p.p95 ?? '-'} ms, max ${p.max ?? '-'} ms`);
  L.push(`  avg endorse ${p.endorseAvg ?? '-'} ms · avg order+commit ${p.commitAvg ?? '-'} ms · total ok ${p.ok}, failed ${p.failed}`);
  L.push('', 'PIPELINE');
  for (const s of state.pipeline.streams) L.push(`  ${s.source}: ${s.lines} lines in ${s.file}, ${s.shipped} shipped, ${s.onChain} on-chain, backlog ${s.backlog}`);
  return L.join('\n') + '\n';
}
http.createServer((req, res) => {
  if (req.url === '/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache', Connection: 'keep-alive' });
    res.write(`data: ${JSON.stringify(state)}\n\n`);
    clients.add(res);
    req.on('close', () => clients.delete(res));
  } else if (req.url === '/report') {
    res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(reportText());
  } else if (req.url === '/state') {
    res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(state));
  } else {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); fs.createReadStream(page).pipe(res);
  }
}).listen(PORT, '127.0.0.1', async () => {
  console.log(`net3 monitor → http://127.0.0.1:${PORT}  (domain ${DOMAIN}, channel ${CHANNEL}, chaincode ${CC || 'auto'})`);
  await initLeader();
  event('info', `monitor started on ${DOMAIN}, Raft leader ${state.leader ? 'orderer' + state.leader : 'unknown'}`);
  await slowTick(); fastTick();
  setInterval(fastTick, 2000);
  setInterval(slowTick, 8000);
  pollStats(); setInterval(pollStats, 5000);
});
