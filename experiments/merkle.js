#!/usr/bin/env node
// Auditor side: rebuild the checkpoint Merkle root from a log FILE, the same way logcc does
// (leaf = sha256("leaf|id|hash"), node = sha256("node|l|r"), odd node moves up), and compare.
//   node merkle.js <file> <source> [expectedRoot]
//   node merkle.js --path <proof.json>      check a ProveLog inclusion proof
const fs = require('node:fs');
const crypto = require('node:crypto');
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const leaf = (id, h) => sha(`leaf|${id}|${h}`);
const node = (l, r) => sha(`node|${l}|${r}`);
function root(leaves) {
  let lv = leaves;
  while (lv.length > 1) {
    const nx = [];
    for (let i = 0; i < lv.length; i += 2) nx.push(i + 1 < lv.length ? node(lv[i], lv[i + 1]) : lv[i]);
    lv = nx;
  }
  return lv[0];
}
if (process.argv[2] === '--path') {
  const p = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));
  let h = leaf(p.id, p.hash);
  for (const s of p.path) h = s.left ? node(s.hash, h) : node(h, s.hash);
  console.log(`proof for ${p.id}: ${h === p.root ? 'VALID' : 'INVALID'}  (${p.path.length} hashes, root ${p.root.slice(0, 16)}…)`);
} else {
  const [file, source, expected] = process.argv.slice(2);
  const lines = fs.readFileSync(file, 'utf8').split('\n'); lines.pop();
  const r = root(lines.map((l, i) => leaf(`${source}-${String(i + 1).padStart(6, '0')}`, sha(l))));
  console.log(`${file.split('/').pop()}: ${lines.length} lines, root ${r.slice(0, 16)}…` + (expected ? `  -> ${r === expected ? 'MATCH' : 'MISMATCH'}` : ''));
}
