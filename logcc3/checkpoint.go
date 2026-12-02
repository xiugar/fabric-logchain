package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// ---------------------------------------------------------------------------
// Checkpoints (new in v3)
//
// A single record proves one line was not edited. It cannot prove that no line
// was left out, or that the lines are in order. A checkpoint does:
//
//   - the company (Org1) seals a range of its records: the chaincode itself reads
//     them from the ledger and computes one Merkle root over them
//   - each checkpoint also commits to the previous one (prevHash), so the
//     checkpoints of a source form a chain that cannot be reordered or cut
//
// An auditor re-hashes the log file, rebuilds the same Merkle root and compares
// it with ONE on-chain value. Edited, deleted, inserted or reordered lines all
// change the root.
//
// Records stay independent keys (parallel writes, no conflicts). Only sealing is
// sequential per source, and sealing is rare.
// ---------------------------------------------------------------------------

const (
	docCheckpoint = "checkpoint"
	docHead       = "checkpointHead"
	docAudits     = "audits"

	maxSeal      = 10000 // records in one checkpoint
	maxCpPerCall = 100   // checkpoints per ListCheckpoints / VerifyCheckpoints call
	maxAudits    = 50    // attestations kept per checkpoint
	maxNote      = 256

	zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

// Checkpoint seals the records of one source with firstId <= id <= lastId.
type Checkpoint struct {
	DocType    string `json:"docType"`
	Source     string `json:"source"`
	Seq        int    `json:"seq"`        // 1, 2, 3 ... per source
	FirstID    string `json:"firstId"`    // first record covered
	LastID     string `json:"lastId"`     // last record covered
	Count      int    `json:"count"`      // how many records are covered
	MerkleRoot string `json:"merkleRoot"` // root over (id, hash) of the covered records, in id order
	PrevHash   string `json:"prevHash"`   // hash of checkpoint seq-1, or 64 zeros for the first
	Hash       string `json:"hash"`       // SHA-256 over all fields above
	Submitter  string `json:"submitter"`
	Timestamp  string `json:"timestamp"`
	TxID       string `json:"txId"`
}

type checkpointHead struct {
	DocType string `json:"docType"`
	Source  string `json:"source"`
	Seq     int    `json:"seq"`
	Hash    string `json:"hash"`
}

// ChainReport is the answer of VerifyCheckpoints.
type ChainReport struct {
	Source      string `json:"source"`
	Valid       bool   `json:"valid"`
	FromSeq     int    `json:"fromSeq"`
	ToSeq       int    `json:"toSeq"`
	Checkpoints int    `json:"checkpoints"` // how many were checked
	Records     int    `json:"records"`     // how many records they cover
	HeadSeq     int    `json:"headSeq"`
	HeadHash    string `json:"headHash"`
	BadSeq      int    `json:"badSeq"`  // first checkpoint that failed, 0 if none
	Problem     string `json:"problem"` // why it failed, "" if valid
}

// ProofStep is one sibling on the path from a record to the Merkle root.
type ProofStep struct {
	Hash string `json:"hash"`
	Left bool   `json:"left"` // true: the sibling is on the left
}

// InclusionProof shows that one record is part of a checkpoint without the other records.
// Check it: h = leaf(id, hash); for each step: h = step.left ? node(step.hash, h) : node(h, step.hash); h must equal root.
type InclusionProof struct {
	Source string      `json:"source"`
	Seq    int         `json:"seq"`
	ID     string      `json:"id"`
	Hash   string      `json:"hash"`
	Index  int         `json:"index"`
	Path   []ProofStep `json:"path"`
	Root   string      `json:"root"`
}

// Audit is one auditor's signed statement about one checkpoint.
type Audit struct {
	Auditor        string `json:"auditor"`        // Org2MSP or Org3MSP
	Result         string `json:"result"`         // PASS | FAIL
	CheckpointHash string `json:"checkpointHash"` // what exactly was audited
	EvidenceHash   string `json:"evidenceHash"`   // SHA-256 of the auditor's own report, or ""
	Note           string `json:"note"`
	Timestamp      string `json:"timestamp"`
	TxID           string `json:"txId"`
}

type auditList struct {
	DocType string   `json:"docType"`
	Source  string   `json:"source"`
	Seq     int      `json:"seq"`
	Audits  []*Audit `json:"audits"`
}

func cpKey(source string, seq int) string    { return fmt.Sprintf("CP~%s~%010d", source, seq) }
func cpHeadKey(source string) string         { return "CPHEAD~" + source }
func auditKey(source string, seq int) string { return fmt.Sprintf("AUDIT~%s~%010d", source, seq) }

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// Merkle tree. "leaf|" and "node|" prefixes keep a leaf from ever being mistaken for an
// inner node; an odd node at the end of a level moves up unchanged (never duplicated).
func leafHash(id, hash string) string { return sha("leaf|" + id + "|" + hash) }
func nodeHash(l, r string) string     { return sha("node|" + l + "|" + r) }

func nextLevel(level []string) []string {
	next := make([]string, 0, (len(level)+1)/2)
	for i := 0; i < len(level); i += 2 {
		if i+1 < len(level) {
			next = append(next, nodeHash(level[i], level[i+1]))
		} else {
			next = append(next, level[i])
		}
	}
	return next
}

func leaves(entries []BatchEntry) []string {
	level := make([]string, len(entries))
	for i, e := range entries {
		level[i] = leafHash(e.ID, e.Hash)
	}
	return level
}

func merkleRoot(entries []BatchEntry) string {
	level := leaves(entries)
	for len(level) > 1 {
		level = nextLevel(level)
	}
	return level[0]
}

func merklePath(entries []BatchEntry, index int) []ProofStep {
	path := []ProofStep{}
	level := leaves(entries)
	for len(level) > 1 {
		if sib := index ^ 1; sib < len(level) {
			path = append(path, ProofStep{Hash: level[sib], Left: sib < index})
		}
		level = nextLevel(level)
		index /= 2
	}
	return path
}

func checkpointHash(c *Checkpoint) string {
	return sha(fmt.Sprintf("%s|%d|%s|%s|%d|%s|%s", c.Source, c.Seq, c.FirstID, c.LastID, c.Count, c.MerkleRoot, c.PrevHash))
}

// recordsInRange reads the records of `source` with firstId <= id <= lastId from the
// ledger, in id order. Both ends must exist and belong to the source.
// In a transaction the range read is re-checked at commit time (phantom protection):
// a record slipped into the range between endorsement and commit invalidates the seal.
func recordsInRange(stub shim.ChaincodeStubInterface, source, firstID, lastID string) ([]BatchEntry, error) {
	type rec struct {
		DocType string `json:"docType"`
		Source  string `json:"source"`
		Hash    string `json:"hash"`
	}
	out := []BatchEntry{}
	take := func(key string, value []byte) {
		var r rec
		// other sources, checkpoints and anything outside the byte-wise range are not part of it
		if json.Unmarshal(value, &r) != nil || r.DocType != "" || r.Source != source || key < firstID || key > lastID {
			return
		}
		out = append(out, BatchEntry{ID: key, Hash: r.Hash})
	}

	it, err := stub.GetStateByRange(firstID, lastID) // lastID itself is excluded by the range, read below
	if err != nil {
		return nil, fmt.Errorf("read range: %v", err)
	}
	defer it.Close()
	for it.HasNext() {
		kv, err := it.Next()
		if err != nil {
			return nil, fmt.Errorf("read range: %v", err)
		}
		take(kv.GetKey(), kv.GetValue())
		if len(out) > maxSeal {
			return nil, fmt.Errorf("more than %d records between %s and %s - seal a smaller range", maxSeal, firstID, lastID)
		}
	}
	last, err := stub.GetState(lastID)
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	take(lastID, last)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })

	if len(out) == 0 || out[0].ID != firstID {
		return nil, fmt.Errorf("first record %s not found for source %s", firstID, source)
	}
	if out[len(out)-1].ID != lastID {
		return nil, fmt.Errorf("last record %s not found for source %s", lastID, source)
	}
	return out, nil
}

func getHead(stub shim.ChaincodeStubInterface, source string) (*checkpointHead, error) {
	b, err := stub.GetState(cpHeadKey(source))
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	if b == nil {
		return &checkpointHead{DocType: docHead, Source: source, Seq: 0, Hash: zeroHash}, nil
	}
	var h checkpointHead
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("checkpoint head of %s is not valid JSON: %v", source, err)
	}
	return &h, nil
}

func getCheckpoint(stub shim.ChaincodeStubInterface, source string, seq int) (*Checkpoint, error) {
	b, err := stub.GetState(cpKey(source, seq))
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	if b == nil {
		return nil, fmt.Errorf("checkpoint %d of %s not found", seq, source)
	}
	var c Checkpoint
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("checkpoint %d of %s is not valid JSON: %v", seq, source, err)
	}
	return &c, nil
}

// ---------------------------------------------------------------- checkpoint writes

// SealCheckpoint seals every record of `source` from firstId to lastId (inclusive) into
// the next checkpoint of that source. Only the log producer (Org1) may seal. The range
// must start after the previous checkpoint's last record, so checkpoints never overlap.
// The Merkle root is computed here, from the ledger - the caller cannot supply its own.
func (c *LogContract) SealCheckpoint(ctx contractapi.TransactionContextInterface, source, firstID, lastID string) (*Checkpoint, error) {
	stub := ctx.GetStub()
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return nil, fmt.Errorf("get submitter: %v", err)
	}
	if msp != writerMSP {
		return nil, fmt.Errorf("only %s may seal checkpoints - %s can read, verify and audit", writerMSP, msp)
	}
	if !validSrc.MatchString(source) {
		return nil, fmt.Errorf("source is required and must be 1-64 chars of letters, digits, _ . -")
	}
	if !validID.MatchString(firstID) || !validID.MatchString(lastID) || firstID > lastID {
		return nil, fmt.Errorf("firstId and lastId must be valid record ids with firstId <= lastId")
	}

	head, err := getHead(stub, source)
	if err != nil {
		return nil, err
	}
	if head.Seq > 0 {
		prev, err := getCheckpoint(stub, source, head.Seq)
		if err != nil {
			return nil, err
		}
		if firstID <= prev.LastID {
			return nil, fmt.Errorf("checkpoint %d already covers up to %s - the next one must start after it", prev.Seq, prev.LastID)
		}
	}

	entries, err := recordsInRange(stub, source, firstID, lastID)
	if err != nil {
		return nil, err
	}
	ts, err := stub.GetTxTimestamp()
	if err != nil {
		return nil, fmt.Errorf("get tx time: %v", err)
	}
	cp := &Checkpoint{
		DocType: docCheckpoint, Source: source, Seq: head.Seq + 1,
		FirstID: firstID, LastID: lastID, Count: len(entries),
		MerkleRoot: merkleRoot(entries), PrevHash: head.Hash,
		Submitter: msp, Timestamp: ts.AsTime().UTC().Format(time.RFC3339), TxID: stub.GetTxID(),
	}
	cp.Hash = checkpointHash(cp)

	b, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	if err := stub.PutState(cpKey(source, cp.Seq), b); err != nil {
		return nil, fmt.Errorf("write state: %v", err)
	}
	hb, err := json.Marshal(checkpointHead{DocType: docHead, Source: source, Seq: cp.Seq, Hash: cp.Hash})
	if err != nil {
		return nil, err
	}
	if err := stub.PutState(cpHeadKey(source), hb); err != nil {
		return nil, fmt.Errorf("write state: %v", err)
	}
	if err := stub.SetEvent("CheckpointSealed", b); err != nil {
		return nil, err
	}
	return cp, nil
}

// RecordAudit lets an auditor (Org2 or Org3) put its verdict on one checkpoint on the
// ledger: who audited what, when, and with which result. The producer cannot audit itself.
// evidenceHash is the SHA-256 of the auditor's own report (kept off-chain), or "".
func (c *LogContract) RecordAudit(ctx contractapi.TransactionContextInterface, source string, seq int, result, evidenceHash, note string) (*Audit, error) {
	stub := ctx.GetStub()
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return nil, fmt.Errorf("get submitter: %v", err)
	}
	if msp == writerMSP {
		return nil, fmt.Errorf("%s produces the logs and cannot audit itself - audits come from the other orgs", writerMSP)
	}
	if result != "PASS" && result != "FAIL" {
		return nil, fmt.Errorf("result must be PASS or FAIL")
	}
	if evidenceHash != "" && !sha256Hex.MatchString(evidenceHash) {
		return nil, fmt.Errorf("evidenceHash must be empty or 64 lowercase hex chars (SHA-256)")
	}
	if len(note) > maxNote {
		return nil, fmt.Errorf("note must be at most %d characters", maxNote)
	}
	if !validSrc.MatchString(source) {
		return nil, fmt.Errorf("source is required and must be 1-64 chars of letters, digits, _ . -")
	}
	cp, err := getCheckpoint(stub, source, seq)
	if err != nil {
		return nil, err
	}

	list := auditList{DocType: docAudits, Source: source, Seq: seq, Audits: []*Audit{}}
	key := auditKey(source, seq)
	b, err := stub.GetState(key)
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	if b != nil {
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("audits of checkpoint %d are not valid JSON: %v", seq, err)
		}
	}
	if len(list.Audits) >= maxAudits {
		return nil, fmt.Errorf("checkpoint %d already has %d audits", seq, maxAudits)
	}
	ts, err := stub.GetTxTimestamp()
	if err != nil {
		return nil, fmt.Errorf("get tx time: %v", err)
	}
	a := &Audit{
		Auditor: msp, Result: result, CheckpointHash: cp.Hash, EvidenceHash: evidenceHash, Note: note,
		Timestamp: ts.AsTime().UTC().Format(time.RFC3339), TxID: stub.GetTxID(),
	}
	list.Audits = append(list.Audits, a) // append-only: earlier audits are never changed

	nb, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	if err := stub.PutState(key, nb); err != nil {
		return nil, fmt.Errorf("write state: %v", err)
	}
	ev, err := json.Marshal(map[string]any{"source": source, "seq": seq, "auditor": msp, "result": result, "txId": a.TxID})
	if err != nil {
		return nil, err
	}
	if err := stub.SetEvent("AuditRecorded", ev); err != nil {
		return nil, err
	}
	return a, nil
}

// ---------------------------------------------------------------- checkpoint reads

// GetCheckpoint returns one checkpoint of a source.
func (c *LogContract) GetCheckpoint(ctx contractapi.TransactionContextInterface, source string, seq int) (*Checkpoint, error) {
	return getCheckpoint(ctx.GetStub(), source, seq)
}

// GetLatestCheckpoint returns the newest checkpoint of a source.
func (c *LogContract) GetLatestCheckpoint(ctx contractapi.TransactionContextInterface, source string) (*Checkpoint, error) {
	head, err := getHead(ctx.GetStub(), source)
	if err != nil {
		return nil, err
	}
	if head.Seq == 0 {
		return nil, fmt.Errorf("source %s has no checkpoint yet", source)
	}
	return getCheckpoint(ctx.GetStub(), source, head.Seq)
}

// ListCheckpoints returns up to `limit` checkpoints of a source starting at fromSeq
// (fromSeq 0 = 1, limit 0 = 100, max 100).
func (c *LogContract) ListCheckpoints(ctx contractapi.TransactionContextInterface, source string, fromSeq, limit int) ([]*Checkpoint, error) {
	stub := ctx.GetStub()
	head, err := getHead(stub, source)
	if err != nil {
		return nil, err
	}
	if fromSeq < 1 {
		fromSeq = 1
	}
	if limit <= 0 || limit > maxCpPerCall {
		limit = maxCpPerCall
	}
	out := []*Checkpoint{}
	for seq := fromSeq; seq <= head.Seq && len(out) < limit; seq++ {
		cp, err := getCheckpoint(stub, source, seq)
		if err != nil {
			return nil, err
		}
		out = append(out, cp)
	}
	return out, nil
}

// VerifyCheckpoints re-checks checkpoints fromSeq..toSeq of a source on this peer
// (0, 0 = all; at most 100 per call):
//   - each checkpoint's own hash is correct
//   - each one links to the previous one (the chain is unbroken)
//   - the records in this peer's state still produce the sealed Merkle root and count
//
// The last point catches a state database edited behind Fabric's back.
func (c *LogContract) VerifyCheckpoints(ctx contractapi.TransactionContextInterface, source string, fromSeq, toSeq int) (*ChainReport, error) {
	stub := ctx.GetStub()
	head, err := getHead(stub, source)
	if err != nil {
		return nil, err
	}
	if fromSeq < 1 {
		fromSeq = 1
	}
	if toSeq < 1 || toSeq > head.Seq {
		toSeq = head.Seq
	}
	if toSeq-fromSeq+1 > maxCpPerCall {
		toSeq = fromSeq + maxCpPerCall - 1
	}
	rep := &ChainReport{Source: source, Valid: true, FromSeq: fromSeq, ToSeq: toSeq, HeadSeq: head.Seq, HeadHash: head.Hash}
	fail := func(seq int, problem string) (*ChainReport, error) {
		rep.Valid, rep.BadSeq, rep.Problem = false, seq, problem
		return rep, nil
	}

	prevHash := zeroHash
	if fromSeq > 1 {
		prev, err := getCheckpoint(stub, source, fromSeq-1)
		if err != nil {
			return fail(fromSeq-1, err.Error())
		}
		prevHash = prev.Hash
	}
	for seq := fromSeq; seq <= toSeq; seq++ {
		cp, err := getCheckpoint(stub, source, seq)
		if err != nil {
			return fail(seq, err.Error())
		}
		if cp.Seq != seq || cp.Source != source {
			return fail(seq, "checkpoint is stored under the wrong key")
		}
		if cp.PrevHash != prevHash {
			return fail(seq, "does not link to the previous checkpoint (chain broken)")
		}
		if checkpointHash(cp) != cp.Hash {
			return fail(seq, "checkpoint content does not match its hash")
		}
		entries, err := recordsInRange(stub, source, cp.FirstID, cp.LastID)
		if err != nil {
			return fail(seq, err.Error())
		}
		if len(entries) != cp.Count {
			return fail(seq, fmt.Sprintf("covers %d records but %d are in the state now", cp.Count, len(entries)))
		}
		if merkleRoot(entries) != cp.MerkleRoot {
			return fail(seq, "records in the state no longer produce the sealed Merkle root")
		}
		rep.Checkpoints++
		rep.Records += cp.Count
		prevHash = cp.Hash
	}
	if toSeq == head.Seq && head.Seq > 0 && prevHash != head.Hash {
		return fail(head.Seq, "head does not match the last checkpoint")
	}
	return rep, nil
}

// ProveLog returns the Merkle path that ties one record to a checkpoint. With it an
// auditor can show a single line belongs to a sealed range without revealing or even
// holding the other lines.
func (c *LogContract) ProveLog(ctx contractapi.TransactionContextInterface, source string, seq int, id string) (*InclusionProof, error) {
	stub := ctx.GetStub()
	cp, err := getCheckpoint(stub, source, seq)
	if err != nil {
		return nil, err
	}
	entries, err := recordsInRange(stub, source, cp.FirstID, cp.LastID)
	if err != nil {
		return nil, err
	}
	if merkleRoot(entries) != cp.MerkleRoot {
		return nil, fmt.Errorf("records in the state no longer produce the Merkle root of checkpoint %d", seq)
	}
	i := sort.Search(len(entries), func(i int) bool { return entries[i].ID >= id })
	if i == len(entries) || entries[i].ID != id {
		return nil, fmt.Errorf("log %s is not covered by checkpoint %d of %s", id, seq, source)
	}
	return &InclusionProof{
		Source: source, Seq: seq, ID: id, Hash: entries[i].Hash, Index: i,
		Path: merklePath(entries, i), Root: cp.MerkleRoot,
	}, nil
}

// GetAudits returns every auditor statement recorded for one checkpoint.
func (c *LogContract) GetAudits(ctx contractapi.TransactionContextInterface, source string, seq int) ([]*Audit, error) {
	b, err := ctx.GetStub().GetState(auditKey(source, seq))
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	list := auditList{Audits: []*Audit{}}
	if b != nil {
		if err := json.Unmarshal(b, &list); err != nil {
			return nil, fmt.Errorf("audits of checkpoint %d are not valid JSON: %v", seq, err)
		}
	}
	return list.Audits, nil
}
