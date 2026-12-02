#!/usr/bin/env node
// Log shipper for logcc.
//
//   node shipper.js ship   <file> <source> [--follow]   hash each new line and StoreLog it
//   node shipper.js watch  <dir>                       follow every *.log in a folder; source = file name (web.log -> web)
//   node shipper.js verify <file> <source>              re-hash the file and check it against the ledger
//   node shipper.js get    <id>                         show one on-chain record
//
// Each line N of <file> gets the ID "<source>-<N padded to 6>", e.g. erp-000003.
// Only the SHA-256 of the line goes on-chain; the line itself never leaves this machine.
const crypto = require('node:crypto');
const fs = require('node:fs');
const { open } = require('./connect');

const path = require('node:path');

const BATCH = 10;                 // lines submitted in parallel (= orderer MaxMessageCount)
// The monitor reads these: one JSON line per transaction, and one report per verify run.
const METRICS = path.join(__dirname, 'metrics.jsonl');
const REPORTS = path.join(__dirname, 'reports');
const record = (m) => fs.appendFileSync(METRICS, JSON.stringify(m) + '\n');
const sha256 = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const idFor = (source, n) => `${source}-${String(n).padStart(6, '0')}`;
const decode = (bytes) => Buffer.from(bytes).toString('utf8');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Complete lines only: a last line without "\n" may still be being written.
function readLines(file) {
  const text = fs.readFileSync(file, 'utf8');
  const lines = text.split('\n');
  lines.pop();
  return lines;
}

// Fabric error -> one readable line (the chaincode's message is in err.details)
function why(err) {
  const d = err.details?.map((x) => x.message).join('; ');
  return d || err.message;
}

// Store one line. Returns {id, block, ms}; throws if it could not be recorded.
async function storeLine(contract, source, id, line, attempt = 1) {
  const t0 = Date.now();
  const hash = sha256(line);
  try {
    // submitAsync = endorse on 2 of 3 orgs + hand the tx to the orderers
    const tx = await contract.submitAsync('StoreLog', { arguments: [id, source, hash] });
    const t1 = Date.now();
    const status = await tx.getStatus();     // wait until it is in a block
    const t2 = Date.now();
    const ok = status.successful;
    record({ t: t2, id, source, ok, block: Number(status.blockNumber), endorseMs: t1 - t0, commitMs: t2 - t1, ms: t2 - t0, code: status.code });
    if (!ok) throw new Error(`${id} invalid, code ${status.code}`);
    return { id, block: status.blockNumber, ms: t2 - t0 };
  } catch (err) {
    // Already recorded with this exact hash (the peer died after the block was cut,
    // or the .shipped file was lost): nothing to resend, carry on.
    if (/already exists/.test(why(err)) &&
        decode(await contract.evaluateTransaction('VerifyLog', id, hash)) === 'true') {
      return { id, block: 'already on-chain', ms: Date.now() - t0 };
    }
    // Our peer went away while we waited for the block: ask again through the backup peer.
    if (err.code === 14 && attempt < 3) return storeLine(contract, source, id, line, attempt + 1);
    if (!/invalid, code/.test(err.message)) record({ t: Date.now(), id, source, ok: false, ms: Date.now() - t0, err: why(err).slice(0, 200) });
    throw err;
  }
}

async function ship(contract, file, source, follow) {
  // Remember how many lines are already on-chain, so a restart doesn't resend them.
  const stateFile = `${file}.${source}.shipped`;
  let done = fs.existsSync(stateFile) ? Number(fs.readFileSync(stateFile, 'utf8')) : 0;

  for (;;) {
    const lines = readLines(file);
    while (done < lines.length) {
      const chunk = lines.slice(done, done + BATCH);
      // Submit the chunk in parallel: different keys, so no MVCC conflicts.
      const results = await Promise.allSettled(chunk.map((line, i) => storeLine(contract, source, idFor(source, done + i + 1), line)));

      for (const r of results) {
        if (r.status === 'fulfilled') console.log(`stored ${r.value.id}  block ${r.value.block}  ${r.value.ms} ms`);
        else console.log(`FAILED ${why(r.reason)}`);
      }
      // Stop at the first failure so we never skip a line.
      const ok = results.findIndex((r) => r.status === 'rejected');
      done += ok === -1 ? chunk.length : ok;
      fs.writeFileSync(stateFile, String(done));
      if (ok !== -1) throw new Error('stopped: fix the error and run again, it resumes from here');
    }
    if (!follow) return console.log(`${done} lines shipped from ${file}`);
    await sleep(2000);                              // tail -f style: check again every 2s
  }
}

// Follow every *.log file in a folder at once. New files are picked up while running.
async function watch(contract, dir) {
  const running = new Set();
  for (;;) {
    for (const f of fs.readdirSync(dir).filter((n) => n.endsWith('.log')).sort()) {
      if (running.has(f)) continue;
      running.add(f);
      const source = f.slice(0, -'.log'.length);
      console.log(`watching ${path.join(dir, f)} as source "${source}"`);
      ship(contract, path.join(dir, f), source, true).catch((err) => {
        console.error(`${source}: ${why(err)}`);
        running.delete(f);              // try this file again on the next scan
      });
    }
    await sleep(5000);
  }
}

async function verify(contract, file, source, who) {
  const lines = readLines(file);
  let good = 0;
  const tampered = [], missing = [], deleted = [];
  for (let n = 1; n <= lines.length; n++) {
    const id = idFor(source, n);
    try {
      const match = decode(await contract.evaluateTransaction('VerifyLog', id, sha256(lines[n - 1]))) === 'true';
      if (match) good++;
      else { tampered.push(n); console.log(`TAMPERED  line ${n} (${id}): file content differs from what was recorded`); }
    } catch (err) {
      missing.push(n);
      console.log(`MISSING   line ${n} (${id}): ${why(err)}`);
    }
  }
  // Lines recorded on-chain but now gone from the file = deleted lines.
  for (let n = lines.length + 1; ; n++) {
    try { await contract.evaluateTransaction('GetLog', idFor(source, n)); }
    catch { break; }
    deleted.push(n);
    console.log(`DELETED   line ${n} (${idFor(source, n)}): on the ledger but no longer in the file`);
  }
  console.log(`${good}/${lines.length} lines verified OK  (checked by ${who.mspId} on ${who.peer})`);
  fs.mkdirSync(REPORTS, { recursive: true });
  fs.writeFileSync(path.join(REPORTS, `verify-${source}.json`), JSON.stringify({
    verifiedBy: who.mspId, peer: who.peer,
    t: Date.now(), file: path.resolve(file), source, lines: lines.length, ok: good,
    tampered, missing, deleted, valid: good === lines.length && !deleted.length,
  }, null, 2));
}

async function main() {
  const [cmd, a, b] = process.argv.slice(2);
  if (!['ship', 'watch', 'verify', 'get'].includes(cmd) || !a || (['ship', 'verify'].includes(cmd) && !b)) {
    console.log('usage: node shipper.js ship <file> <source> [--follow] | watch <dir> | verify <file> <source> | get <id>');
    process.exit(1);
  }
  const conn = open();
  const { contract, close } = conn;
  try {
    if (cmd === 'ship') await ship(contract, a, b, process.argv.includes('--follow'));
    if (cmd === 'watch') await watch(contract, a);
    if (cmd === 'verify') await verify(contract, a, b, conn);
    if (cmd === 'get') console.log(JSON.parse(decode(await contract.evaluateTransaction('GetLog', a))));
  } catch (err) {
    console.error(why(err));
    process.exitCode = 1;
  } finally {
    close();
  }
}

main();
