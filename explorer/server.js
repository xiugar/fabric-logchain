#!/usr/bin/env node
// Ledger explorer for net3: every block, every database record, every threat and its status.
//   node server.js     -> http://127.0.0.1:7778
// Read-only. It never submits a transaction and never writes to CouchDB. The "control tests"
// are peer queries: the chaincode runs and answers, but nothing is sent to the orderers.
// Env (for tests): PORT, DATA_DIR, COUCH_<peer key> (e.g. COUCH_1=http://127.0.0.1:9999)
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const L = require('./lib');

const ROOT = path.join(os.homedir(), 'fabric-log');
const SHIPPER = path.join(ROOT, 'shipper');
const MODS = path.join(SHIPPER, 'node_modules');
const grpc = require(path.join(MODS, '@grpc/grpc-js'));
const { connect, signers } = require(path.join(MODS, '@hyperledger/fabric-gateway'));

const NET = path.join(ROOT, 'net3/organizations/peerOrganizations');
const BIN = path.join(ROOT, 'fabric-samples/bin');
const DOMAIN = 'sugar.com', CHANNEL = 'logchannel', CC = 'logcc';
const PORT = Number(process.env.PORT || 7778);
const INCIDENTS = path.join(process.env.DATA_DIR || __dirname, 'incidents.json');
const COUCH_AUTH = 'Basic ' + Buffer.from('admin:adminpw').toString('base64');   // lab default from compose-net.yaml
const GRACE_MS = 5000;          // a difference must last this long: a block may be half-way into a database

const PEERS = [
  { key: '1', org: 1, name: 'peer0.org1', port: 7051, db: 'couchdb0', couch: 5984 },
  { key: '1b', org: 1, name: 'peer1.org1', port: 8051, db: 'couchdb3', couch: 8984 },
  { key: '2', org: 2, name: 'peer0.org2', port: 9051, db: 'couchdb1', couch: 7984 },
  { key: '3', org: 3, name: 'peer0.org3', port: 11051, db: 'couchdb2', couch: 9984 },
];
for (const p of PEERS) {
  p.url = process.env[`COUCH_${p.key}`] || `http://127.0.0.1:${p.couch}`;
  p.state = { ok: null }; p.copy = { ok: null, ready: false, docs: new Map(), since: '0' };
  p.result = null; p.pendingSince = new Map();
}
const ORDERERS = [1, 2, 3].map((n) => ({ n, name: `orderer${n}.org${n}`, admin: 6053 + n * 1000, state: { ok: null } }));
const orgDir = (n) => `${NET}/org${n}.${DOMAIN}`;
const firstFile = (d) => path.join(d, fs.readdirSync(d)[0]);
const tryJSON = (s) => { try { return JSON.parse(s); } catch { return null; } };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function run(cmd, args, env = {}, timeout = 10000) {
  return new Promise((resolve) => execFile(cmd, args,
    { env: { ...process.env, PATH: `${BIN}:${process.env.PATH}`, ...env }, timeout, maxBuffer: 64 << 20 },
    (err, out, e) => resolve({ ok: !err, out: String(out), text: (out + e).replace(/\x1b\[[0-9;]*m/g, '') })));
}
// Talk to exactly this peer (the gateway could pick another peer of the same org).
const peerCmd = (p, args) => run('peer', args, {
  FABRIC_CFG_PATH: path.join(ROOT, 'fabric-samples/config'), FABRIC_LOGGING_SPEC: 'ERROR',
  CORE_PEER_TLS_ENABLED: 'true', CORE_PEER_LOCALMSPID: `Org${p.org}MSP`, CORE_PEER_ADDRESS: `localhost:${p.port}`,
  CORE_PEER_TLS_ROOTCERT_FILE: `${orgDir(p.org)}/tlsca/tlsca.org${p.org}.${DOMAIN}-cert.pem`,
  CORE_PEER_MSPCONFIGPATH: `${orgDir(p.org)}/users/User1@org${p.org}.${DOMAIN}/msp`,
});
const ccQuery = (p, args) => peerCmd(p, ['chaincode', 'query', '-C', CHANNEL, '-n', CC, '-c', JSON.stringify({ Args: args })]);

// ---------------------------------------------------------------- the chain
const blocks = [];               // decoded blocks, index = block number
const breaks = [];               // links or data hashes that do not add up
const expected = new Map();      // the logcc state rebuilt from VALID transactions
const everWritten = new Map();   // key -> [{block, tx, txId, time, del}]
const invalid = [];              // transactions the peers rejected at validation
const lineMax = new Map();       // source -> highest shipped line number
const chain = { source: null, error: null, txs: 0 };

function ingest(b) {
  if (b.number !== blocks.length) return;
  const before = blocks[b.number - 1];
  b.linkOk = b.number === 0 || b.prev === before.hash;
  if (!b.linkOk) breaks.push({ block: b.number, problem: `previous-hash does not match block ${b.number - 1}` });
  if (!b.dataOk) breaks.push({ block: b.number, problem: 'transactions do not match the data hash' });
  b.kind = L.blockKind(b);
  b.invalid = b.txs.filter((t) => t.code !== 0).length;
  b.time = Math.max(0, ...b.txs.map((t) => t.time || 0)) || null;
  // A block writes each key to the database once, however many of its transactions touch it.
  const touched = new Map();
  b.txs.forEach((t, i) => {
    chain.txs++;
    if (t.code !== 0) { invalid.push({ block: b.number, tx: i, id: t.id, status: t.status, fn: t.fn, creator: t.creator, endorsers: t.endorsers, time: t.time, args: t.args.slice(0, 2) }); return; }
    for (const w of t.writes) {
      if (w.ns !== CC) continue;
      if (!everWritten.has(w.key)) everWritten.set(w.key, []);
      everWritten.get(w.key).push({ block: b.number, tx: i, txId: t.id, time: t.time, del: w.del });
      touched.set(w.key, { w, i, t });
    }
  });
  for (const [key, { w, i, t }] of touched) {
    if (w.del) { expected.delete(key); continue; }
    const value = tryJSON(w.value);
    const writes = new Set(everWritten.get(key).map((x) => x.block)).size;
    expected.set(key, { value, h: L.valueHash(value), block: b.number, tx: i, txId: t.id, time: t.time, writes });
    const m = key.match(/^(.+)-(\d{6})$/);
    if (m && value && !value.docType && value.source === m[1]) lineMax.set(m[1], Math.max(lineMax.get(m[1]) || 0, Number(m[2])));
  }
  blocks.push(b);
}

async function followChain() {
  // Read through an auditor's peer first, so the history does not depend on Org1.
  const order = [PEERS[2], PEERS[3], PEERS[0]];
  for (let i = 0; ; i++) {
    const p = order[i % order.length];
    let client, gateway, stream;
    try {
      const org = `org${p.org}.${DOMAIN}`, host = `${p.name}.${DOMAIN}`, m = `${orgDir(p.org)}/users/User1@${org}/msp`;
      client = new grpc.Client(`localhost:${p.port}`, grpc.credentials.createSsl(fs.readFileSync(`${orgDir(p.org)}/peers/${host}/tls/ca.crt`)), { 'grpc.ssl_target_name_override': host });
      gateway = connect({
        client, identity: { mspId: `Org${p.org}MSP`, credentials: fs.readFileSync(firstFile(`${m}/signcerts`)) },
        signer: signers.newPrivateKeySigner(crypto.createPrivateKey(fs.readFileSync(firstFile(`${m}/keystore`)))),
      });
      stream = await gateway.getNetwork(CHANNEL).getBlockEvents({ startBlock: BigInt(blocks.length) });
      chain.source = p.name; chain.error = null;
      let n = 0;
      for await (const block of stream) {
        ingest(L.decodeBlock(block));
        if (++n % 100 === 0) await new Promise(setImmediate);   // keep the web page responsive
      }
    } catch (e) { chain.error = `${p.name}: ${e.message}`.slice(0, 200); }
    finally { try { stream && stream.close(); gateway && gateway.close(); client && client.close(); } catch {} }
    chain.source = null;
    await sleep(2000);
  }
}
const topHeight = () => Math.max(0, ...PEERS.filter((p) => p.state.ok).map((p) => p.state.height));
// Fully caught up with at least one peer that answered: only then can anything be judged.
const synced = () => !!chain.source && topHeight() > 0 && blocks.length >= topHeight();

// ---------------------------------------------------------------- peers, orderers, databases
async function pollPeer(p) {
  const r = await peerCmd(p, ['channel', 'getinfo', '-c', CHANNEL]);
  const m = r.text.match(/Blockchain info: (\{.*\})/), j = m && tryJSON(m[1]);
  p.state = j ? { ok: true, height: Number(j.height), hash: Buffer.from(j.currentBlockHash, 'base64').toString('hex') } : { ok: false };
}
async function pollOrderer(o) {
  const d = orgDir(o.n), tls = `${d}/orderers/${o.name}.${DOMAIN}/tls`;
  const r = await run('osnadmin', ['channel', 'list', '-c', CHANNEL, '-o', `localhost:${o.admin}`,
    '--ca-file', `${d}/tlsca/tlsca.org${o.n}.${DOMAIN}-cert.pem`, '--client-cert', `${tls}/server.crt`, '--client-key', `${tls}/server.key`]);
  const j = tryJSON(r.out.slice(Math.max(0, r.out.indexOf('{'))));
  o.state = j && j.name ? { ok: true, height: j.height, status: j.status } : { ok: false };
}
const couchGet = (p, what, ms = 20000) => fetch(`${p.url}/${CHANNEL}_${CC}${what}`, { headers: { Authorization: COUCH_AUTH }, signal: AbortSignal.timeout(ms) });

// CouchDB's change feed: the whole database once, afterwards only what changed. Direct
// edits appear in it like any other change. A full re-read every 10 minutes is a safety net.
async function pollCouch(p) {
  const c = p.copy;
  try {
    const full = !c.ready || Date.now() - c.fullAt > 600000;
    const docs = full ? new Map() : c.docs;
    let since = full ? '0' : c.since;
    for (;;) {
      const res = await couchGet(p, `/_changes?include_docs=true&limit=5000&since=${encodeURIComponent(since)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const j = await res.json();
      for (const r of j.results) docs.set(r.id, L.summarizeDoc(r.doc || { _rev: r.changes[0].rev }, r.deleted));
      since = j.last_seq;
      if (!j.results.length || !j.pending) break;
    }
    p.copy = { ok: true, ready: true, docs, since, fullAt: full ? Date.now() : c.fullAt, checkedAt: Date.now() };
  } catch (e) { p.copy = { ...c, ok: false, ready: false, error: e.message }; }   // not ready: re-read everything next time
}

function compareAll() {
  for (const p of PEERS) {
    if (!p.copy.ok || !p.copy.ready || !synced()) { if (p.result) p.result.fresh = false; continue; }
    // A stopped peer's database is only behind: judge it up to the last block it holds.
    let upTo = p.state.ok ? p.state.height - 1 : -1;
    if (!p.state.ok) for (const d of p.copy.docs.values()) if (d.ver && d.ver[0] < blocks.length && d.ver[0] > upTo) upTo = d.ver[0];
    const r = L.compareCopy(expected, everWritten, p.copy.docs, upTo);
    const seen = new Map(), t = Date.now();
    for (const b of r.bad) { const k = b.kind + '|' + b.key; seen.set(k, p.pendingSince.get(k) || t); }
    const waiting = r.bad.filter((b) => t - seen.get(b.kind + '|' + b.key) < GRACE_MS).length;
    p.pendingSince = seen;
    r.bad = r.bad.filter((b) => t - seen.get(b.kind + '|' + b.key) >= GRACE_MS);
    p.result = { ...r, waiting, fresh: true, at: t, badMap: new Map(r.bad.map((b) => [b.key, b.kind])), traceMap: new Map(r.traces.map((x) => [x.key, x])) };
  }
}

// ---------------------------------------------------------------- checkpoints, files, evidence
let checkpoints = [];            // rebuilt from the ledger, with their audits
let sealedRanges = new Map();
function buildCheckpoints() {
  const list = [], audits = new Map();
  for (const [key, e] of expected) {
    if (key.startsWith('AUDIT~') && e.value) audits.set(`${e.value.source}|${e.value.seq}`, e.value.audits || []);
    if (key.startsWith('CP~') && e.value) list.push({ ...e.value, block: e.block });
  }
  checkpoints = list.map((c) => ({ ...c, audits: audits.get(`${c.source}|${c.seq}`) || [] })).sort((a, b) => a.block - b.block);
  sealedRanges = new Map();
  for (const c of checkpoints) sealedRanges.set(c.source, [...(sealedRanges.get(c.source) || []), c]);
}
const sealedBy = (key, v) => (v && !v.docType && (sealedRanges.get(v.source) || []).find((c) => key >= c.firstId && key <= c.lastId)) || null;

const cpVerdicts = new Map();    // "peer key|source" -> latest VerifyCheckpoints answer from that peer
let cpAt = null;
async function pollCheckpoints() {
  if (!synced()) return;
  for (const source of sealedRanges.keys()) await Promise.all(PEERS.map(async (p) => {
    const reports = [];
    for (let from = 1, head = 1; from <= head;) {          // the chaincode limits how many it checks per call
      const j = p.state.ok ? tryJSON((await ccQuery(p, ['VerifyCheckpoints', source, String(from), '0'])).out) : null;
      if (!j || typeof j.valid !== 'boolean') { reports.length = 0; break; }
      reports.push(j); head = j.headSeq;
      if (!j.valid || j.toSeq < from) break;
      from = j.toSeq + 1;
    }
    const last = reports[reports.length - 1];
    cpVerdicts.set(`${p.key}|${source}`, last
      ? { peer: p.name, source, known: true, valid: last.valid, badSeq: last.badSeq, problem: last.problem, at: Date.now() }
      : { peer: p.name, source, known: false, at: Date.now() });
  }));
  cpAt = Date.now();
}

function walk(dir, keep, depth = 3, out = []) {
  let list; try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of list) {
    const f = path.join(dir, e.name);
    if (e.isDirectory() && depth > 0 && e.name !== 'node_modules') walk(f, keep, depth - 1, out);
    else if (e.isFile() && keep(e.name)) out.push(f);
  }
  return out;
}
let files = [], reports = [], evidence = [], filesAt = null;
function pollFiles() {
  if (!synced()) return;
  files = walk(SHIPPER, (n) => n.endsWith('.shipped')).map((f) => {
    const base = f.slice(0, -'.shipped'.length), dot = base.lastIndexOf('.');
    const source = base.slice(dot + 1), file = base.slice(0, dot);
    const out = { source, file: path.relative(ROOT, file) };
    try {
      const lines = fs.readFileSync(file, 'utf8').split('\n'); lines.pop();   // same rule as shipper.js
      return { ...out, ...L.compareFile(lines, source, lineMax.get(source) || 0, (id) => expected.get(id)?.value?.hash) };
    } catch (e) { return { ...out, error: e.code === 'ENOENT' ? 'the log file is gone' : e.message, gone: e.code === 'ENOENT' }; }
  });
  reports = walk(path.join(SHIPPER, 'reports'), (n) => n.endsWith('.json'), 0)
    .map((f) => tryJSON(fs.readFileSync(f, 'utf8'))).filter((r) => r && r.source)
    .map((r) => ({ source: r.source, file: r.file, t: r.t, by: r.verifiedBy, valid: r.valid, ok: r.ok, lines: r.lines, tampered: r.tampered || [], missing: r.missing || [], deleted: r.deleted || [] }));
  const have = new Map();
  for (const f of [...walk(path.join(SHIPPER, 'reports'), (n) => n.endsWith('.json')), ...walk(path.join(ROOT, 'report/experiments'), (n) => n.endsWith('.json'))])
    try { have.set(L.sha256(fs.readFileSync(f)), path.relative(ROOT, f)); } catch {}
  evidence = checkpoints.flatMap((c) => c.audits.map((a) => ({
    source: c.source, seq: c.seq, auditor: a.auditor, result: a.result, hash: a.evidenceHash, time: a.timestamp,
    checkpointOk: a.checkpointHash === c.hash, file: a.evidenceHash ? have.get(a.evidenceHash) || null : null,
  })));
  filesAt = Date.now();
}

// ---------------------------------------------------------------- refused attempts and control tests
const refused = new Map();       // txID -> attempt found in the peers' gateway logs
const logSince = new Map();
async function pollRefused() {
  for (const p of PEERS) {
    const since = logSince.get(p.key), started = new Date(Date.now() - 2000).toISOString();
    const r = await run('sh', ['-c', `docker logs ${since ? '--since "$2"' : ''} "$1" 2>&1 | grep -a "Endorse call to endorser failed" || true`, 'sh', `${p.name}.${DOMAIN}`, since || ''], {}, 60000);
    if (!r.ok) continue;
    logSince.set(p.key, started);
    for (const line of r.text.split('\n')) {
      const tx = line.match(/txID=(\w+)/), time = line.match(/^(\S+ [\d:.]+) UTC/), err = line.match(/chaincode response 500, (.*?)"?$/);
      if (!tx || !err || !line.includes(`channel=${CHANNEL} `) || !line.includes(`chaincode=${CC} `) || refused.has(tx[1])) continue;
      const msg = err[1].replace(/\\"/g, '"');
      const kind = /may store logs/.test(msg) ? 'T5' : /cannot audit itself/.test(msg) ? 'T6' : /already exists/.test(msg) ? 'T2' : /may seal|already covers/.test(msg) ? 'T12' : null;
      refused.set(tx[1], { tx: tx[1], time: time ? Date.parse(time[1].replace(' ', 'T') + 'Z') : null, via: p.name, msg, kind });
    }
  }
}
const ZERO = '0'.repeat(64);
let probes = [], probesAt = null;
async function runProbes() {
  if (!synced()) return;
  const rec = [...expected].find(([, e]) => e.value && !e.value.docType && e.value.source !== 'caliper');
  const cp = checkpoints[checkpoints.length - 1];
  const tests = [
    { threat: 'T5', peer: '2', name: 'Org2 writes a log', args: ['StoreLog', 'probe-000001', 'probe', ZERO], want: /only Org1MSP may store/ },
    rec && { threat: 'T2', peer: '1', name: `Org1 overwrites ${rec[0]}`, args: ['StoreLog', rec[0], rec[1].value.source, ZERO], want: /already exists/ },
    cp && { threat: 'T12', peer: '2', name: 'Org2 seals a checkpoint', args: ['SealCheckpoint', cp.source, cp.firstId, cp.lastId], want: /may seal checkpoints/ },
    cp && { threat: 'T12', peer: '1', name: `Org1 re-seals ${cp.source}`, args: ['SealCheckpoint', cp.source, cp.firstId, cp.lastId], want: /already covers/ },
    cp && { threat: 'T6', peer: '1', name: 'Org1 audits itself', args: ['RecordAudit', cp.source, String(cp.seq), 'PASS', '', 'probe'], want: /cannot audit itself/ },
  ].filter(Boolean);
  const out = [];
  for (const t of tests) {
    const p = PEERS.find((x) => x.key === t.peer), r = await ccQuery(p, t.args);
    const msg = (r.text.match(/message:"(.*?)"\s*$/m) || [])[1] || r.text.trim().split('\n').pop().slice(0, 200);
    // refused = the expected rule answered; accepted = the rule is gone; anything else = could not test
    out.push({ threat: t.threat, name: t.name, peer: p.name, result: t.want.test(r.text) ? 'refused' : r.ok ? 'accepted' : 'unknown', msg: r.ok ? 'the chaincode accepted the call (simulated only, nothing was written)' : msg, at: Date.now() });
  }
  probes = out; probesAt = Date.now();
}

// ---------------------------------------------------------------- incidents: opened and resolved over time
let incidents = [];
try { incidents = JSON.parse(fs.readFileSync(INCIDENTS, 'utf8')); } catch {}
function saveIncidents() {
  fs.writeFileSync(INCIDENTS + '.tmp', JSON.stringify(incidents, null, 1));
  fs.renameSync(INCIDENTS + '.tmp', INCIDENTS);
}
// known=false means the check could not run. Never close an incident on that.
function track(threat, scope, known, text, keys = []) {
  if (!known) return;
  const cur = incidents.find((i) => i.threat === threat && i.scope === scope && !i.resolvedAt);
  if (text && !cur) incidents.unshift({ threat, scope, text, keys: keys.slice(0, 50), openedAt: Date.now(), resolvedAt: null });
  else if (text && cur) {
    const merged = [...new Set([...cur.keys, ...keys])].slice(0, 50);
    if (merged.length === cur.keys.length && cur.text === text) return;
    cur.keys = merged; cur.text = text;
  } else if (!text && cur) cur.resolvedAt = Date.now();
  else return;
  incidents = [...incidents.filter((i) => !i.resolvedAt), ...incidents.filter((i) => i.resolvedAt)].slice(0, 500).sort((a, b) => b.openedAt - a.openedAt);
  saveIncidents();
}

// ---------------------------------------------------------------- threats
// Status: active (happening now) · warning (needs attention) · traces (happened before, not now)
//         blocked (tried and refused) · protected (check passes) · limit (not covered) · unknown
let threats = [];
function buildThreats() {
  const T = [], ready = synced(), list = (a, n = 5) => a.slice(0, n).join(', ') + (a.length > n ? ` and ${a.length - n} more` : '');
  const add = (id, thesis, name, how, status, evidence, at) => T.push({ id, thesis, name, how, status, evidence, at });

  // T1 log files
  const badFiles = files.filter((f) => f.gone || f.altered?.length || f.removed?.length || f.gaps?.length);
  for (const f of files) {
    const what = f.gone ? 'the log file is gone' : [f.altered?.length && `altered lines ${list(f.altered)}`, f.removed?.length && `removed lines ${list(f.removed)}`, f.gaps?.length && `not on the ledger: lines ${list(f.gaps)}`].filter(Boolean).join('; ');
    track('T1', f.file, ready && (!f.error || f.gone), what ? `${f.file}: ${what}` : null);
  }
  const unreadable = files.filter((f) => f.error && !f.gone);
  add('T1', true, 'Log file edited, deleted, reordered or added to', 'Each line of every shipped log file is hashed again and compared with the ledger.',
    !filesAt ? 'unknown' : badFiles.length ? 'active' : unreadable.length || !files.length ? 'unknown' : 'protected',
    [...files.map((f) => f.error ? `${f.file}: ${f.error}` : `${f.file}: ${f.ok} of ${f.onLedger} recorded lines match` + (f.altered.length ? `, ALTERED lines ${list(f.altered)}` : '') + (f.removed.length ? `, REMOVED lines ${list(f.removed)}` : '') + (f.gaps.length ? `, not on the ledger: ${list(f.gaps)}` : '')),
      ...reports.filter((r) => !r.valid).map((r) => `Earlier check of ${r.file} (${r.by}, ${new Date(r.t).toLocaleString('sv')}) found: tampered ${list(r.tampered) || 'none'}, missing ${list(r.missing) || 'none'}, deleted ${list(r.deleted) || 'none'}`)], filesAt);

  // rules enforced by the chaincode: a control test plus real refused attempts
  const rule = (id, name, how) => {
    const mine = probes.filter((p) => p.threat === id), hits = [...refused.values()].filter((r) => r.kind === id).sort((a, b) => b.time - a.time);
    const accepted = mine.filter((p) => p.result === 'accepted'), unsure = mine.filter((p) => p.result === 'unknown');
    track(id, 'control test', mine.length > 0 && !unsure.length, accepted.length ? `Rule not enforced: ${accepted.map((p) => p.name).join(', ')}` : null);
    return { status: accepted.length ? 'active' : !mine.length || unsure.length ? 'unknown' : hits.length ? 'blocked' : 'protected', hits, name, how,
      evidence: [...mine.map((p) => `Control test "${p.name}": ${p.result}`), hits.length ? `${hits.length} real attempt(s) refused, latest ${new Date(hits[0].time).toLocaleString('sv')}` : 'No real attempts in the available peer gateway logs'] };
  };
  const t2 = rule('T2');
  add('T2', true, 'Recorded hash replaced with a new one', 'The chaincode has no overwrite function. A repeated ID is refused. Some refusals are harmless shipper retries.', t2.status, t2.evidence, probesAt);

  // T3 endorsement policy
  const pol = invalid.filter((t) => t.status === 'ENDORSEMENT_POLICY_FAILURE');
  add('T3', true, 'One organization approves its own transaction', 'Two of the three organizations must sign. Every peer marks other transactions invalid, so they change nothing.',
    !ready ? 'unknown' : pol.length ? 'blocked' : 'protected',
    pol.length ? pol.slice(-4).reverse().map((t) => `Block ${t.block}: ${t.fn} by ${t.creator}, signed only by ${t.endorsers.join(', ')}, marked invalid`) : ['No such transaction on the chain'], ready ? Date.now() : null);

  // T4 databases
  const fresh = PEERS.filter((p) => p.result?.fresh);
  const dirty = PEERS.filter((p) => p.result?.bad.length), traced = PEERS.filter((p) => p.result?.traces.length);
  for (const p of PEERS) for (const kind of ['edited', 'deleted', 'injected']) {
    const keys = (p.result?.bad || []).filter((b) => b.kind === kind).map((b) => b.key);
    track('T4', `${p.db}|${kind}`, !!p.result?.fresh && !p.result.waiting, keys.length ? `${p.db} (${p.name}): ${keys.length} record(s) ${kind}: ${list(keys)}` : null, keys);
  }
  add('T4', true, 'CouchDB changed directly', 'The correct state is rebuilt from the blocks and compared with every record in each database. Extra revisions reveal edits that were later restored.',
    dirty.length ? 'active' : fresh.length < PEERS.length ? 'unknown' : traced.length ? 'traces' : 'protected',
    PEERS.map((p) => !p.result ? `${p.db}: not checked yet` : `${p.db} (${p.name}): ${p.result.match} records match` + (p.result.bad.length ? `, PROBLEMS: ${list(p.result.bad.map((b) => `${b.key} ${b.kind}`))}` : '') + (p.result.behind ? `, ${p.result.behind} not there yet (behind)` : '') +
      (p.result.traces.length ? `. Past changes: ${list(p.result.traces.map((x) => `${x.key} has ${x.revisions} revisions but ${x.writes} ledger write(s)`))}` : '') + (p.result.fresh ? '' : ' (last known result)')),
    fresh.length ? Math.min(...fresh.map((p) => p.result.at)) : null);

  const t5 = rule('T5'), t6 = rule('T6');
  add('T5', true, 'Auditor writes a fake log', 'Only Org1 may store logs. The chaincode checks the caller\'s certificate.', t5.status, t5.evidence, probesAt);
  add('T6', true, 'Company audits itself', 'RecordAudit refuses Org1. Only Org2 and Org3 can record an audit result.', t6.status, t6.evidence, probesAt);

  // T7 outages
  const polled = PEERS.every((p) => p.state.ok !== null) && ORDERERS.every((o) => o.state.ok !== null);
  const downP = PEERS.filter((p) => p.state.ok === false), downO = ORDERERS.filter((o) => o.state.ok === false);
  const lag = PEERS.filter((p) => p.state.ok && topHeight() - p.state.height > 5);
  // The orderers know about blocks before any peer does: catches all peers being frozen together.
  const ordTop = Math.max(0, ...ORDERERS.filter((o) => o.state.ok).map((o) => Number(o.state.height)));
  const frozen = polled && topHeight() > 0 && ordTop - topHeight() > 20;
  for (const x of [...PEERS, ...ORDERERS]) track('T7', x.name, x.state.ok !== null, x.state.ok === false ? `${x.name} is not answering` : null);
  track('T7', 'block delivery', polled && topHeight() > 0 && ordTop > 0, frozen ? `Peers are ${ordTop - topHeight()} blocks behind the orderers (try restarting the peers)` : null);
  const org1Down = PEERS.filter((p) => p.org === 1).every((p) => p.state.ok === false);
  add('T7', true, 'A peer or orderer goes down', 'Raft still works with one orderer down. Org1 has a backup peer. A block gap of more than 20 between peers and orderers is also reported.',
    !polled ? 'unknown' : downO.length > 1 || org1Down || frozen || downP.length === PEERS.length ? 'active' : downP.length || downO.length || lag.length ? 'warning' : 'protected',
    [`${PEERS.length - downP.length} of ${PEERS.length} peers and ${3 - downO.length} of 3 orderers answer`, `Highest block count: peers ${topHeight()}, orderers ${ordTop}`,
      ...[...downP, ...downO].map((x) => `${x.name} is not answering`), ...lag.map((p) => `${p.name} is ${topHeight() - p.state.height} blocks behind`)], polled ? Date.now() : null);

  // T8 to T10: limits named in the thesis
  const pending = files.filter((f) => f.pending);
  add('T8', true, 'Logs forged before shipping, or the shipper is stopped', 'The system cannot detect forged input. It can only show lines that have not reached the ledger. Until then, those lines are unprotected.',
    pending.length ? 'warning' : 'limit', pending.length ? pending.map((f) => `${f.file}: ${f.pending} line(s) not on the ledger yet`) : ['No unshipped lines. Forged input still cannot be detected.'], filesAt);
  add('T9', true, 'Two of the three organizations work together', 'Together they can meet the signing rule. This cannot be detected automatically.', 'limit', ['A known limit of the 2-of-3 policy'], null);
  add('T10', true, 'Guessing a short, predictable line from its hash', 'Timestamps and process IDs make guessing harder. Adding a secret key (HMAC) would prevent it.', 'limit', ['Partly covered: the hashes have no secret key'], null);

  // T11 chain
  const at = PEERS.filter((p) => p.state.ok && blocks[p.state.height - 1]);
  const fork = at.filter((p) => blocks[p.state.height - 1].hash !== p.state.hash);
  track('T11', 'links', blocks.length > 0, breaks.length ? `Chain broken: ${list(breaks.map((b) => `block ${b.block} (${b.problem})`))}` : null);
  for (const p of PEERS) track('T11', p.name, at.includes(p), fork.includes(p) ? `${p.name}'s latest block differs from the chain read through ${chain.source || 'another peer'}` : null);
  add('T11', false, 'Block history rewritten', 'Every block hash and link is recalculated here, then each peer\'s latest block hash is compared with the result. Orderer signatures are not checked.',
    breaks.length || fork.length ? 'active' : !ready || at.length < PEERS.length ? 'unknown' : 'protected',
    [`${blocks.length} blocks recalculated, ${breaks.length} problem(s)`, `${at.length - fork.length} of ${PEERS.length} peers confirmed to hold this chain`, ...breaks.slice(0, 5).map((b) => `Block ${b.block}: ${b.problem}`), ...fork.map((p) => `${p.name} has a different block`)], ready ? Date.now() : null);

  // T12 checkpoints
  const v = [...cpVerdicts.values()], badCp = v.filter((x) => x.known && !x.valid), unk = v.filter((x) => !x.known), t12 = rule('T12');
  for (const x of v) track('T12', `${x.peer}|${x.source}`, x.known, x.known && !x.valid ? `${x.peer}: ${x.source} checkpoint ${x.badSeq}: ${x.problem}` : null);
  add('T12', false, 'Checkpoint broken, re-sealed or sealed by an auditor', 'Each peer runs VerifyCheckpoints on its own database. Only Org1 can seal, and ranges cannot overlap.',
    badCp.length || t12.status === 'active' ? 'active' : !cpAt || unk.length || t12.status === 'unknown' ? 'unknown' : t12.status,
    [`${checkpoints.length} checkpoint(s): ${v.length - badCp.length - unk.length} of ${v.length} peer checks valid`, ...badCp.map((x) => `${x.peer}: ${x.source} checkpoint ${x.badSeq}: ${x.problem}`), ...t12.evidence], cpAt);

  // T13 evidence
  const lost = evidence.filter((e) => e.hash && !e.file), wrong = evidence.filter((e) => !e.checkpointOk), failed = evidence.filter((e) => e.result === 'FAIL');
  for (const e of evidence) track('T13', `${e.source}|${e.seq}|${e.auditor}|${e.time}`, ready && !!filesAt, e.hash && !e.file ? `${e.auditor}'s evidence for ${e.source} checkpoint ${e.seq} was not found (changed, moved or deleted)` : null);
  add('T13', false, 'Audit evidence changed after the audit', 'Each evidence hash on the ledger is compared with the report files in shipper/reports and report/experiments.',
    !filesAt ? 'unknown' : wrong.length ? 'active' : lost.length || failed.length ? 'warning' : 'protected',
    evidence.map((e) => `${e.source} checkpoint ${e.seq}, ${e.auditor}, ${e.result}: ` + (!e.checkpointOk ? 'AUDIT POINTS TO A DIFFERENT CHECKPOINT' : !e.hash ? 'no evidence attached' : e.file ? `evidence matches ${e.file}` : `no file matches evidence hash ${e.hash.slice(0, 12)}… (changed, moved or deleted)`)), filesAt);
  threats = T;
}

// ---------------------------------------------------------------- answers for the page
function recordStatus(key) {
  const bad = {}, traces = {};
  for (const p of PEERS) {
    if (p.result?.badMap.has(key)) bad[p.key] = p.result.badMap.get(key);
    if (p.result?.traceMap.has(key)) traces[p.key] = p.result.traceMap.get(key).revisions;
  }
  return { bad, traces };
}
const sourceOf = (e) => (e?.value?.docType ? '(checkpoints & audits)' : e?.value?.source || '(other)');
function sourceTable() {
  const m = new Map();
  for (const [key, e] of expected) {
    const s = sourceOf(e), r = m.get(s) || { source: s, count: 0, sealed: 0, last: 0, system: !!e.value?.docType };
    r.count++; if (sealedBy(key, e.value)) r.sealed++; r.last = Math.max(r.last, e.time || 0); m.set(s, r);
  }
  return [...m.values()].sort((a, b) => b.count - a.count);
}
let sourcesCache = [], sourcesAtBlock = -1;
function summary() {
  if (sourcesAtBlock !== blocks.length) { sourcesCache = sourceTable(); sourcesAtBlock = blocks.length; }
  return {
    now: Date.now(), channel: CHANNEL, chaincode: CC, synced: synced(),
    chain: { ...chain, blocks: blocks.length, target: topHeight(), breaks: breaks.length, invalid: invalid.length, tip: blocks.length ? blocks[blocks.length - 1].hash : null, tipTime: blocks.length ? blocks[blocks.length - 1].time : null },
    peers: PEERS.map((p) => ({
      key: p.key, org: p.org, name: p.name, db: p.db, ...p.state, hashOk: p.state.ok && blocks[p.state.height - 1] ? blocks[p.state.height - 1].hash === p.state.hash : null,
      copy: { ok: p.copy.ok, error: p.copy.error, checkedAt: p.result?.at, fresh: !!p.result?.fresh, match: p.result?.match, behind: p.result?.behind,
        bad: p.result ? ['edited', 'deleted', 'injected'].map((k) => [k, p.result.bad.filter((b) => b.kind === k).length]) : null, traces: p.result?.traces.length ?? null },
    })),
    orderers: ORDERERS.map((o) => ({ n: o.n, name: o.name, ...o.state })),
    records: expected.size, sources: sourcesCache, checkpoints, files, threats, incidents: incidents.slice(0, 100),
    refused: [...refused.values()].sort((a, b) => b.time - a.time).slice(0, 100), refusedTotal: refused.size,
    invalid: invalid.slice(-100).reverse(), probes, probesAt,
  };
}
const brief = (b) => ({ n: b.number, hash: b.hash, prev: b.prev, txs: b.txs.length, kind: b.kind, invalid: b.invalid, ok: b.linkOk && b.dataOk, time: b.time, fns: [...new Set(b.txs.map((t) => t.fn))].slice(0, 3) });

const routes = {
  '/api/summary': () => summary(),
  '/api/strip': (q) => blocks.slice(Math.max(0, Number(q.get('from')) || 0)).map((b) => [b.number, b.txs.length, b.kind, b.invalid, b.linkOk && b.dataOk ? 1 : 0, b.time]),
  '/api/latest': () => blocks.slice(-6).map(brief),
  '/api/block': (q) => {
    const n = Number(q.get('n')), b = q.get('n') && blocks[n];
    if (!b) return null;
    return { ...brief(b), dataHash: b.dataHash, linkOk: b.linkOk, dataOk: b.dataOk, txs: b.txs,
      before: blocks[n - 1] ? brief(blocks[n - 1]) : null, after: blocks[n + 1] ? brief(blocks[n + 1]) : null };
  },
  '/api/records': (q) => {
    const source = q.get('source') || '', only = q.get('only') || '', text = (q.get('q') || '').toLowerCase();
    const offset = Math.max(0, Number(q.get('offset')) || 0), limit = 50;
    const keys = new Set(expected.keys());
    for (const p of PEERS) if (p.result) for (const x of [...p.result.bad, ...p.result.traces]) keys.add(x.key);   // also records that should not exist
    const rows = [];
    let total = 0;
    for (const key of [...keys].sort()) {
      const e = expected.get(key), s = sourceOf(e);
      if (source === '!bench' ? s === 'caliper' : source && s !== source) continue;
      if (text && !key.toLowerCase().includes(text) && !String(e?.value?.hash || '').startsWith(text)) continue;
      const st = recordStatus(key), cp = sealedBy(key, e?.value);
      if (only === 'bad' && !Object.keys(st.bad).length) continue;
      if (only === 'traces' && !Object.keys(st.traces).length) continue;
      if (only === 'sealed' && !cp) continue;
      if (only === 'unsealed' && (cp || !e || e.value?.docType)) continue;
      if (total++ < offset || rows.length >= limit) continue;
      rows.push({ key, source: s, hash: e?.value?.hash || null, block: e?.block ?? null, time: e?.time ?? null, sealed: cp ? cp.seq : null, ...st });
    }
    return { total, offset, limit, rows };
  },
  '/api/record': async (q) => {
    const key = q.get('key') || '', e = expected.get(key);
    if (!key) return null;
    const cp = sealedBy(key, e?.value);
    const copies = await Promise.all(PEERS.map(async (p) => {
      const out = { peer: p.name, db: p.db, org: p.org };
      try {
        const r = await couchGet(p, '/' + encodeURIComponent(key), 3000);
        if (r.status === 404) return { ...out, state: e ? 'deleted' : 'absent' };
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        const d = await r.json(), s = L.summarizeDoc(d), { _id, _rev, '~version': v, ...value } = d;
        const good = e && s.h === e.h && s.ver && s.ver[0] === e.block && s.ver[1] === e.tx;
        return { ...out, state: !e ? 'injected' : good ? 'match' : 'edited', value, rev: _rev, gen: s.gen, version: s.ver };
      } catch (err) { return { ...out, state: 'unreachable', error: err.message }; }
    }));
    return { key, expected: e ? { value: e.value, block: e.block, tx: e.tx, txId: e.txId, writes: e.writes } : null, history: everWritten.get(key) || [], sealed: cp ? { source: cp.source, seq: cp.seq, block: cp.block } : null, copies };
  },
};

http.createServer(async (req, res) => {
  // Only answer to our own address, so another website cannot read the ledger through the browser.
  if (![`127.0.0.1:${PORT}`, `localhost:${PORT}`].includes(req.headers.host) || req.method !== 'GET') { res.writeHead(403); return res.end(); }
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    return fs.createReadStream(path.join(__dirname, 'index.html')).pipe(res);
  }
  const fn = Object.hasOwn(routes, url.pathname) ? routes[url.pathname] : null;
  let status = 200, body = null;
  try { body = fn ? await fn(url.searchParams) : null; if (body === null) status = 404; }
  catch (e) { status = 500; body = { error: e.message }; console.error(e); }
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(body));
}).listen(PORT, '127.0.0.1', () => {
  console.log(`ledger explorer → http://127.0.0.1:${PORT}`);
  followChain();
  // Each job waits for its own previous run, so a slow check never piles up.
  const every = async (ms, job) => { for (;;) { try { await job(); } catch (e) { console.error('check failed:', e.message); } await sleep(ms); } };
  every(3000, async () => {
    await Promise.all([...PEERS.map(pollPeer), ...ORDERERS.map(pollOrderer), ...PEERS.map(pollCouch)]);
    buildCheckpoints(); compareAll(); buildThreats();
  });
  every(10000, pollFiles);
  every(10000, pollRefused);
  every(20000, pollCheckpoints);
  every(60000, async () => { for (let i = 0; i < 60 && (!synced() || !expected.size); i++) await sleep(1000); buildCheckpoints(); await runProbes(); });
});
