// Pure functions for the explorer: decode Fabric blocks, recompute their hashes, and
// compare a CouchDB copy with what the blocks say should be there. No network, no state.
const crypto = require('node:crypto');
const path = require('node:path');
const { common, peer, ledger, msp } = require(path.join(__dirname, '../shipper/node_modules/@hyperledger/fabric-protos'));
const { TxReadWriteSet, kvrwset } = ledger.rwset;

const sha256 = (x) => crypto.createHash('sha256').update(x).digest('hex');
const buf = (u8) => Buffer.from(u8);
const CODE = Object.fromEntries(Object.entries(peer.TxValidationCode).map(([k, v]) => [v, k]));

// Same JSON value -> same text, whatever the field order (CouchDB reorders fields).
function canonical(v) {
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (v && typeof v === 'object') return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return JSON.stringify(v);
}
const valueHash = (v) => sha256(canonical(v));

// Block hash = SHA-256 of the ASN.1 DER header (number, previous hash, data hash).
function headerHash(number, prev, data) {
  let hex = BigInt(number).toString(16);
  if (hex.length % 2) hex = '0' + hex;
  let n = Buffer.from(hex, 'hex');
  if (n[0] & 0x80) n = Buffer.concat([Buffer.from([0]), n]);
  const tlv = (tag, b) => Buffer.concat([Buffer.from([tag, b.length]), b]);
  return sha256(tlv(0x30, Buffer.concat([tlv(2, n), tlv(4, prev), tlv(4, data)])));
}

const mspOf = (bytes) => { try { return msp.SerializedIdentity.deserializeBinary(bytes).getMspid(); } catch { return '?'; } };

function decodeTx(bytes, code) {
  const payload = common.Payload.deserializeBinary(common.Envelope.deserializeBinary(bytes).getPayload_asU8());
  const ch = common.ChannelHeader.deserializeBinary(payload.getHeader().getChannelHeader_asU8());
  const sh = common.SignatureHeader.deserializeBinary(payload.getHeader().getSignatureHeader_asU8());
  const ts = ch.getTimestamp();
  const tx = {
    id: ch.getTxId(), type: ch.getType(), code, status: CODE[code] || `CODE_${code}`,
    time: ts ? ts.getSeconds() * 1000 + Math.floor(ts.getNanos() / 1e6) : null,
    creator: mspOf(sh.getCreator_asU8()), endorsers: [], cc: '', fn: '', args: [], writes: [],
  };
  if (tx.type !== common.HeaderType.ENDORSER_TRANSACTION) {
    tx.fn = tx.type === common.HeaderType.CONFIG ? 'channel config' : `type ${tx.type}`;
    return tx;
  }
  for (const action of peer.Transaction.deserializeBinary(payload.getData_asU8()).getActionsList()) {
    const cap = peer.ChaincodeActionPayload.deserializeBinary(action.getPayload_asU8());
    const cpp = peer.ChaincodeProposalPayload.deserializeBinary(cap.getChaincodeProposalPayload_asU8());
    const spec = peer.ChaincodeInvocationSpec.deserializeBinary(cpp.getInput_asU8()).getChaincodeSpec();
    const args = spec.getInput().getArgsList_asU8().map((a) => buf(a).toString('utf8'));
    tx.cc = spec.getChaincodeId() ? spec.getChaincodeId().getName() : '';
    tx.fn = args[0] || '';
    tx.args = args.slice(1);
    const act = cap.getAction();
    tx.endorsers.push(...act.getEndorsementsList().map((e) => mspOf(e.getEndorser_asU8())));
    const prp = peer.ProposalResponsePayload.deserializeBinary(act.getProposalResponsePayload_asU8());
    const ca = peer.ChaincodeAction.deserializeBinary(prp.getExtension_asU8());
    for (const ns of TxReadWriteSet.deserializeBinary(ca.getResults_asU8()).getNsRwsetList())
      for (const w of kvrwset.KVRWSet.deserializeBinary(ns.getRwset_asU8()).getWritesList())
        tx.writes.push({ ns: ns.getNamespace(), key: w.getKey(), del: w.getIsDelete(), value: buf(w.getValue_asU8()).toString('utf8') });
  }
  return tx;
}

function decodeBlock(block) {
  const h = block.getHeader();
  const raw = block.getData().getDataList_asU8().map(buf);
  const number = Number(h.getNumber());
  const prev = buf(h.getPreviousHash_asU8()), data = buf(h.getDataHash_asU8());
  const meta = block.getMetadata().getMetadataList_asU8();
  const flags = meta[common.BlockMetadataIndex.TRANSACTIONS_FILTER] || [];
  return {
    number, prev: prev.toString('hex'), dataHash: data.toString('hex'),
    hash: headerHash(number, prev, data),
    dataOk: sha256(Buffer.concat(raw)) === data.toString('hex'),
    // a block without a flag for a transaction was not validated: 254 = NOT_VALIDATED
    txs: raw.map((b, i) => {
      const code = flags.length > i ? flags[i] : 254;
      // one unreadable transaction must not stop the whole chain from loading
      try { return decodeTx(b, code); }
      catch (e) { return { id: '', type: -1, code, status: CODE[code] || `CODE_${code}`, time: null, creator: '?', endorsers: [], cc: '', fn: 'unreadable: ' + e.message, args: [], writes: [], decodeError: true }; }
    }),
  };
}

// Colour group for a block.
function blockKind(b) {
  const fns = b.txs.map((t) => t.fn);
  if (fns.some((f) => ['SealCheckpoint', 'RecordAudit'].includes(f))) return 'seal';
  if (b.txs.some((t) => t.cc && !t.cc.startsWith('_') && t.cc !== 'lscc')) return 'data';
  return 'network';
}

// Fabric's "~version" field -> [block, tx] of the last write.
function decodeVersion(s) {
  try {
    const b = Buffer.from(s, 'base64');
    if (b[0] !== 0x0a) return null;
    const p = b.subarray(2, 2 + b[1]);
    const read = (o) => { const n = p[o]; let v = 0; for (let i = 1; i <= n; i++) v = v * 256 + p[o + i]; return [v, o + 1 + n]; };
    const [block, o] = read(0);
    return [block, read(o)[0]];
  } catch { return null; }
}

// One CouchDB document -> what we keep in memory for comparing.
function summarizeDoc(doc, deleted = false) {
  const gen = Number(String(doc._rev || '0').split('-')[0]);
  if (deleted || doc._deleted) return { deleted: true, gen };
  const { _id, _rev, '~version': v, ...value } = doc;
  return { h: valueHash(value), ver: decodeVersion(v || ''), gen };
}

// Compare one CouchDB copy with the state rebuilt from the blocks.
//   expected: key -> { h, block, tx, writes }     everWritten: Map of all keys ever written
//   docs:     key -> summarizeDoc()               upTo: last block this copy should contain
function compareCopy(expected, everWritten, docs, upTo) {
  const bad = [], traces = [];
  let match = 0, behind = 0;
  for (const [key, e] of expected) {
    if (e.block > upTo) { behind++; continue; }
    const d = docs.get(key);
    if (!d || d.deleted) bad.push({ key, kind: 'deleted' });
    else if (d.h !== e.h || !d.ver || d.ver[0] !== e.block || d.ver[1] !== e.tx) bad.push({ key, kind: 'edited' });
    else {
      match++;
      // Fabric saves a document at most once per valid write. More revisions than writes
      // means something else saved it too, even if the content is right again now.
      if (d.gen > e.writes) traces.push({ key, revisions: d.gen, writes: e.writes });
    }
  }
  for (const [key, d] of docs) {
    if (key.startsWith('_design/') || expected.has(key)) continue;
    if (!d.deleted) bad.push({ key, kind: 'injected' });
    else if (!everWritten.has(key)) traces.push({ key, revisions: d.gen, writes: 0 });
  }
  return { match, behind, bad, traces };
}

// Compare a log file's complete lines with the ledger.
function compareFile(lines, source, ledgerMax, getHash) {
  const r = { lines: lines.length, onLedger: ledgerMax, ok: 0, altered: [], removed: [], gaps: [], pending: 0 };
  for (let n = 1; n <= Math.max(lines.length, ledgerMax); n++) {
    const want = getHash(`${source}-${String(n).padStart(6, '0')}`);
    if (n > ledgerMax) r.pending++;
    else if (!want) r.gaps.push(n);
    else if (n > lines.length) r.removed.push(n);
    else if (sha256(lines[n - 1]) !== want) r.altered.push(n);
    else r.ok++;
  }
  return r;
}

module.exports = { sha256, canonical, valueHash, headerHash, decodeBlock, blockKind, decodeVersion, summarizeDoc, compareCopy, compareFile };
