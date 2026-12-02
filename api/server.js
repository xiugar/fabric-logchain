#!/usr/bin/env node
// REST API for logcc: other systems send log lines over HTTP, the API hashes them
// and stores the hash on the blockchain (net3 / logchannel / logcc).
//
//   node server.js                       -> http://127.0.0.1:8080
//   env: PORT (8080), API_KEY (optional; if set, clients must send header  x-api-key)
//
// Endpoints
//   GET  /health                     is the API connected to Fabric?
//   POST /logs        {source, line, id?}       store one log line   -> {id, hash, txId, block}
//   POST /logs/batch  {source, lines: [...]}    store many lines     -> [{id, hash, txId, block} | {error}]
//   GET  /logs/:id                              read the on-chain record
//   POST /logs/:id/verify  {line}               does this line match the ledger? -> {valid}
const http = require('node:http');
const crypto = require('node:crypto');
const { open } = require('../shipper/connect');

const PORT = Number(process.env.PORT || 8080);
const API_KEY = process.env.API_KEY || '';
const { contract } = open();

const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const decode = (b) => Buffer.from(b).toString('utf8');
const why = (err) => err.details?.map((d) => d.message).join('; ') || err.message;
let counter = 0;
// ID = source + time + counter: unique and sortable by time, no shared sequence needed
const newId = (source) => `${source}-${Date.now()}-${String(++counter % 1e6).padStart(6, '0')}`;
const validSource = (s) => typeof s === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(s);

async function store(source, line, id) {
  id = id || newId(source);
  const hash = sha256(line);
  const tx = await contract.submitAsync('StoreLog', { arguments: [id, source, hash] });  // endorse + send to orderer
  const status = await tx.getStatus();                                                  // wait for the block
  if (!status.successful) throw Object.assign(new Error(`transaction invalid (validation code ${status.code})`), { http: 409 });
  return { id, hash, txId: tx.getTransactionId(), block: Number(status.blockNumber) };
}

function send(res, code, body) {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body, null, 2) + '\n');
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (c) => { data += c; if (data.length > 1e6) reject(Object.assign(new Error('body too large (max 1 MB)'), { http: 413 })); });
    req.on('end', () => {
      try { resolve(data ? JSON.parse(data) : {}); }
      catch { reject(Object.assign(new Error('body must be JSON'), { http: 400 })); }
    });
  });
}

// Chaincode errors like "not found" / "already exists" become 404 / 409 instead of 500
function httpCode(err) {
  if (err.http) return err.http;
  const m = why(err);
  if (/not found/.test(m)) return 404;
  if (/already exists/.test(m)) return 409;
  if (/required|must be/.test(m)) return 400;
  return 502;   // Fabric unreachable or other network problem
}

http.createServer(async (req, res) => {
  const t0 = Date.now();
  const url = new URL(req.url, 'http://x');
  const parts = url.pathname.split('/').filter(Boolean);   // e.g. ['logs', 'web-123', 'verify']
  try {
    if (API_KEY && req.headers['x-api-key'] !== API_KEY) return send(res, 401, { error: 'missing or wrong x-api-key' });

    if (req.method === 'GET' && url.pathname === '/health') {
      await contract.evaluateTransaction('GetLog', 'health-check').catch((e) => { if (!/not found/.test(why(e))) throw e; });
      return send(res, 200, { ok: true, channel: 'logchannel', chaincode: 'logcc' });
    }

    if (req.method === 'POST' && url.pathname === '/logs') {
      const { source, line, id } = await readBody(req);
      if (!validSource(source) || typeof line !== 'string' || !line) return send(res, 400, { error: 'need {source, line}; source = letters, digits, _ . - (max 64)' });
      return send(res, 201, await store(source, line, id));
    }

    if (req.method === 'POST' && url.pathname === '/logs/batch') {
      const { source, lines } = await readBody(req);
      if (!validSource(source) || !Array.isArray(lines) || !lines.length || lines.length > 500) return send(res, 400, { error: 'need {source, lines: [...]} with 1-500 lines' });
      // submitted in parallel: different keys, so they can share blocks without conflicts
      const out = await Promise.all(lines.map((l) => store(source, String(l)).catch((e) => ({ error: why(e) }))));
      return send(res, out.some((r) => r.error) ? 207 : 201, out);
    }

    if (req.method === 'GET' && parts[0] === 'logs' && parts.length === 2) {
      return send(res, 200, JSON.parse(decode(await contract.evaluateTransaction('GetLog', parts[1]))));
    }

    if (req.method === 'POST' && parts[0] === 'logs' && parts[2] === 'verify' && parts.length === 3) {
      const { line } = await readBody(req);
      if (typeof line !== 'string') return send(res, 400, { error: 'need {line}' });
      const hash = sha256(line);
      const valid = decode(await contract.evaluateTransaction('VerifyLog', parts[1], hash)) === 'true';
      return send(res, 200, { id: parts[1], valid, hash });
    }

    send(res, 404, { error: 'unknown endpoint' });
  } catch (err) {
    send(res, httpCode(err), { error: why(err) });
  } finally {
    console.log(`${new Date().toISOString()} ${req.method} ${url.pathname} ${res.statusCode} ${Date.now() - t0}ms`);
  }
}).listen(PORT, '127.0.0.1', () => console.log(`logcc API → http://127.0.0.1:${PORT}${API_KEY ? '  (x-api-key required)' : ''}`));
