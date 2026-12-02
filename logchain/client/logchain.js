#!/usr/bin/env node
// Usage:
//   node logchain.js ship   <file> <source> [--follow] [--batch N] [--interval ms]
//   node logchain.js verify <source> [<file>]
//   node logchain.js head   <source>
//   node logchain.js get    <source> <seq>
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { open } = require('./connect');

const GENESIS = '0'.repeat(64);
const dec = (bytes) => JSON.parse(Buffer.from(bytes).toString('utf8'));
const blen = (s) => Buffer.byteLength(s, 'utf8');

// Must stay byte-identical to computeHash in chaincode/logchain.go
function computeHash(e) {
  const s = `${blen(e.source)}:${e.source}|${e.seq}|${blen(e.level)}:${e.level}|${blen(e.message)}:${e.message}` +
    `|${blen(e.clientTs)}:${e.clientTs}|${blen(e.txTs)}:${e.txTs}|${e.prevHash}`;
  return crypto.createHash('sha256').update(s, 'utf8').digest('hex');
}

// "2026-10-14T10:00:01Z ERROR something" -> level/message; anything else -> INFO
function parseLine(line) {
  const m = line.match(/^(\S+)\s+(DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\s+(.*)$/i);
  if (m) return { clientTs: m[1], level: m[2].toUpperCase(), message: m[3] };
  return { clientTs: new Date().toISOString(), level: 'INFO', message: line };
}

async function submitBatch(contract, source, entries) {
  const res = dec(await contract.submitTransaction('AppendBatch', source, JSON.stringify(entries)));
  console.log(`committed ${entries.length} entries -> ${source} head seq=${res.seq} hash=${res.hash.slice(0, 16)}…`);
}

async function ship(contract, file, source, opts) {
  const offsetFile = `${file}.${source}.offset`;
  let offset = fs.existsSync(offsetFile) ? Number(fs.readFileSync(offsetFile, 'utf8')) : 0;
  let pending = '';
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  for (;;) {
    const size = fs.statSync(file).size;
    if (size < offset) offset = 0; // file rotated/truncated
    if (size > offset) {
      const fd = fs.openSync(file, 'r');
      const buf = Buffer.alloc(size - offset);
      fs.readSync(fd, buf, 0, buf.length, offset);
      fs.closeSync(fd);
      const text = pending + buf.toString('utf8');
      const lines = text.split('\n');
      pending = lines.pop(); // incomplete last line stays buffered
      const consumed = size - blen(pending);
      const entries = lines.filter((l) => l.length).map(parseLine);
      for (let i = 0; i < entries.length; i += opts.batch) {
        await submitBatch(contract, source, entries.slice(i, i + opts.batch));
      }
      offset = consumed;
      pending = '';
      fs.writeFileSync(offsetFile, String(offset)); // only advance after the commit succeeded
    }
    if (!opts.follow) return;
    await sleep(opts.interval);
  }
}

async function verify(contract, source, file) {
  const onchain = dec(await contract.evaluateTransaction('VerifyChain', source));
  console.log('on-chain VerifyChain :', onchain.valid ? `OK (${onchain.entries} entries)` : `FAILED seq=${onchain.badSeq}: ${onchain.problem}`);

  // independent client-side check: pull the entries and recompute everything locally
  const entries = dec(await contract.evaluateTransaction('GetRange', source, '1', '0')) || [];
  let prev = GENESIS, ok = true;
  entries.forEach((e, i) => {
    if (ok && (e.seq !== i + 1 || e.prevHash !== prev || computeHash(e) !== e.hash)) {
      console.log(`client re-hash       : FAILED at seq=${e.seq}`);
      ok = false;
    }
    prev = e.hash;
  });
  const head = dec(await contract.evaluateTransaction('GetHead', source));
  if (ok && (head.seq !== entries.length || head.hash !== prev)) {
    console.log('client re-hash       : FAILED (head does not match chain end)');
    ok = false;
  }
  if (ok) console.log(`client re-hash       : OK (${entries.length} entries, head ${head.hash.slice(0, 16)}…)`);

  let fileOk = true;
  if (file) { // compare the original log file with what the ledger holds
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter((l) => l.length);
    const bad = lines.findIndex((l, i) => !entries[i] || parseLine(l).message !== entries[i].message);
    fileOk = bad === -1 && lines.length <= entries.length;
    console.log('file vs ledger       :', fileOk ? `OK (${lines.length} lines match)` : `MISMATCH at line ${bad + 1}`);
  }
  return onchain.valid && ok && fileOk;
}

(async () => {
  const [cmd, ...args] = process.argv.slice(2);
  const flag = (name, def) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : def; };
  const { contract, close } = open();
  try {
    if (cmd === 'ship') {
      await ship(contract, path.resolve(args[0]), args[1],
        { follow: args.includes('--follow'), batch: Number(flag('--batch', 50)), interval: Number(flag('--interval', 1000)) });
    } else if (cmd === 'verify') {
      process.exitCode = (await verify(contract, args[0], args[1])) ? 0 : 2;
    } else if (cmd === 'head') {
      console.log(dec(await contract.evaluateTransaction('GetHead', args[0])));
    } else if (cmd === 'get') {
      console.log(dec(await contract.evaluateTransaction('GetLog', args[0], args[1])));
    } else {
      console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(1, 6).join('\n'));
    }
  } finally { close(); }
})().catch((e) => { console.error(e.details || e.message || e); process.exit(1); });
