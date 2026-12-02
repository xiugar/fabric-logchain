package main

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/cid"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
	"github.com/hyperledger/fabric-protos-go-apiv2/ledger/queryresult"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Minimal in-memory fakes: only the stub methods the write path and the key
// reads use. Rich queries and history need a real peer (tested on net3).
type fakeStub struct {
	shim.ChaincodeStubInterface
	state  map[string][]byte
	events map[string][]byte
}

func (s *fakeStub) GetState(k string) ([]byte, error) { return s.state[k], nil }
func (s *fakeStub) PutState(k string, v []byte) error { s.state[k] = v; return nil }
func (s *fakeStub) GetTxID() string                   { return "tx-1" }

// range read: keys in [start, end), sorted
type fakeIter struct {
	shim.StateQueryIteratorInterface
	kvs []*queryresult.KV
}

func (it *fakeIter) HasNext() bool { return len(it.kvs) > 0 }
func (it *fakeIter) Close() error  { return nil }
func (it *fakeIter) Next() (*queryresult.KV, error) {
	kv := it.kvs[0]
	it.kvs = it.kvs[1:]
	return kv, nil
}
func (s *fakeStub) GetStateByRange(start, end string) (shim.StateQueryIteratorInterface, error) {
	keys := []string{}
	for k := range s.state {
		if k >= start && k < end {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	it := &fakeIter{}
	for _, k := range keys {
		it.kvs = append(it.kvs, &queryresult.KV{Key: k, Value: s.state[k]})
	}
	return it, nil
}
func (s *fakeStub) SetEvent(n string, p []byte) error { s.events[n] = p; return nil }
func (s *fakeStub) GetTxTimestamp() (*timestamppb.Timestamp, error) {
	return &timestamppb.Timestamp{Seconds: 1794300000}, nil
}

type fakeID struct {
	cid.ClientIdentity
	msp string
}

func (f fakeID) GetMSPID() (string, error) { return f.msp, nil }

type fakeCtx struct {
	contractapi.TransactionContextInterface
	stub *fakeStub
	msp  string
}

func (c *fakeCtx) GetStub() shim.ChaincodeStubInterface  { return c.stub }
func (c *fakeCtx) GetClientIdentity() cid.ClientIdentity { return fakeID{msp: c.msp} }

func newCtx() *fakeCtx {
	return &fakeCtx{stub: &fakeStub{state: map[string][]byte{}, events: map[string][]byte{}}, msp: "Org1MSP"}
}

var (
	hashA = strings.Repeat("a", 64)
	hashB = strings.Repeat("b", 64)
)

func wantErr(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("want error containing %q, got %v", part, err)
	}
}

func TestStoreGetVerify(t *testing.T) {
	c, ctx := &LogContract{}, newCtx()
	if err := c.StoreLog(ctx, "core-000001", "core", hashA); err != nil {
		t.Fatal(err)
	}
	rec, err := c.GetLog(ctx, "core-000001")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Submitter != "Org1MSP" || rec.TxID != "tx-1" || rec.Hash != hashA || rec.Source != "core" || !strings.HasSuffix(rec.Timestamp, "Z") {
		t.Fatalf("unexpected record %+v", rec)
	}
	if ok, _ := c.VerifyLog(ctx, "core-000001", hashA); !ok {
		t.Fatal("matching hash should verify")
	}
	if ok, _ := c.VerifyLog(ctx, "core-000001", hashB); ok {
		t.Fatal("different hash must not verify")
	}
	if ok, _ := c.LogExists(ctx, "core-000001"); !ok {
		t.Fatal("LogExists should be true")
	}
	if ok, _ := c.LogExists(ctx, "nope"); ok {
		t.Fatal("LogExists should be false")
	}
	var ev StoredEvent
	if err := json.Unmarshal(ctx.stub.events["LogStored"], &ev); err != nil || ev.Count != 1 || ev.FirstID != "core-000001" {
		t.Fatalf("bad event %+v (%v)", ev, err)
	}
}

func TestNoOverwriteAndValidation(t *testing.T) {
	c, ctx := &LogContract{}, newCtx()
	if err := c.StoreLog(ctx, "x-1", "x", hashA); err != nil {
		t.Fatal(err)
	}
	wantErr(t, c.StoreLog(ctx, "x-1", "x", hashB), "already exists")
	if ok, _ := c.VerifyLog(ctx, "x-1", hashA); !ok {
		t.Fatal("original record must survive an overwrite attempt")
	}
	wantErr(t, c.StoreLog(ctx, "", "x", hashA), "required")
	wantErr(t, c.StoreLog(ctx, "x-2", "", hashA), "required")
	wantErr(t, c.StoreLog(ctx, "x 2", "x", hashA), "must be")
	wantErr(t, c.StoreLog(ctx, "x-2", "x", strings.ToUpper(hashA)), "must be 64 lowercase hex")
	wantErr(t, c.StoreLog(ctx, "x-2", "x", "abc"), "must be 64 lowercase hex")
	_, err := c.GetLog(ctx, "x-2")
	wantErr(t, err, "not found")
	_, err = c.VerifyLog(ctx, "x-2", hashA)
	wantErr(t, err, "not found")
}

func TestV1RecordStillReadable(t *testing.T) {
	c, ctx := &LogContract{}, newCtx()
	ctx.stub.state["old-1"] = []byte(`{"id":"old-1","source":"old","hash":"` + hashA + `","submitter":"Org2MSP","timestamp":"2026-11-09T05:00:00Z"}`)
	rec, err := c.GetLog(ctx, "old-1")
	if err != nil || rec.TxID != "" || rec.Submitter != "Org2MSP" {
		t.Fatalf("v1 record: %+v %v", rec, err)
	}
	wantErr(t, c.StoreLog(ctx, "old-1", "old", hashB), "already exists")
}

func TestBatch(t *testing.T) {
	c, ctx := &LogContract{}, newCtx()
	entries := `[{"id":"b-1","hash":"` + hashA + `"},{"id":"b-2","hash":"` + hashB + `"}]`
	n, err := c.StoreLogBatch(ctx, "b", entries)
	if err != nil || n != 2 {
		t.Fatalf("batch: %d %v", n, err)
	}
	var ev StoredEvent
	_ = json.Unmarshal(ctx.stub.events["LogStored"], &ev)
	if ev.Count != 2 || ev.FirstID != "b-1" || ev.LastID != "b-2" {
		t.Fatalf("bad event %+v", ev)
	}

	// all-or-nothing: b-3 is new but b-1 exists -> nothing written
	_, err = c.StoreLogBatch(ctx, "b", `[{"id":"b-3","hash":"`+hashA+`"},{"id":"b-1","hash":"`+hashA+`"}]`)
	wantErr(t, err, "already exists")
	// (a real peer discards the whole write set on error; here we check the order of checks)
	_, err = c.StoreLogBatch(ctx, "b", `[{"id":"d-1","hash":"`+hashA+`"},{"id":"d-1","hash":"`+hashB+`"}]`)
	wantErr(t, err, "twice in this batch")
	if ok, _ := c.LogExists(ctx, "d-1"); ok {
		t.Fatal("duplicate batch must be rejected before any write")
	}
	_, err = c.StoreLogBatch(ctx, "b", `[{"id":"e-1","hash":"`+hashA+`"},{"id":"e-2","hash":"bad"}]`)
	wantErr(t, err, "must be 64 lowercase hex")
	if ok, _ := c.LogExists(ctx, "e-1"); ok {
		t.Fatal("invalid batch must be rejected before any write")
	}
	_, err = c.StoreLogBatch(ctx, "b", `[]`)
	wantErr(t, err, "1-500")
	_, err = c.StoreLogBatch(ctx, "b", `not json`)
	wantErr(t, err, "JSON array")

	res, err := c.VerifyBatch(ctx, `[{"id":"b-1","hash":"`+hashA+`"},{"id":"b-2","hash":"`+hashA+`"},{"id":"b-9","hash":"`+hashA+`"}]`)
	if err != nil {
		t.Fatal(err)
	}
	got := res[0].Status + "," + res[1].Status + "," + res[2].Status
	if got != "OK,TAMPERED,MISSING" {
		t.Fatalf("VerifyBatch = %s", got)
	}
}

// The contract must be accepted by contractapi (function signatures, metadata schema).
func TestContractMetadata(t *testing.T) {
	if _, err := contractapi.NewChaincode(&LogContract{}); err != nil {
		t.Fatal(err)
	}
}

// Auditors (Org2, Org3) can read and verify but never write.
func TestOnlyOrg1Writes(t *testing.T) {
	c := &LogContract{}
	ctx := newCtx()
	if err := c.StoreLog(ctx, "a-1", "core", hashA); err != nil {
		t.Fatal(err)
	}
	ctx.msp = "Org2MSP"
	wantErr(t, c.StoreLog(ctx, "a-2", "core", hashB), "only Org1MSP may store logs")
	if _, err := c.StoreLogBatch(ctx, "core", `[{"id":"a-3","hash":"`+hashB+`"}]`); err == nil {
		t.Fatal("Org2 batch write should fail")
	}
	if ok, err := c.VerifyLog(ctx, "a-1", hashA); err != nil || !ok {
		t.Fatalf("Org2 must still be able to verify: %v %v", ok, err)
	}
	if len(ctx.stub.state) != 1 {
		t.Fatalf("Org2 wrote state: %d keys", len(ctx.stub.state))
	}
}

// ---------------------------------------------------------------- v3: checkpoints and audits

func h(i int) string { return fmt.Sprintf("%064x", i) }

// store n records "<src>-000001".."<src>-00000n" starting at line `from`
func seed(t *testing.T, c *LogContract, ctx *fakeCtx, src string, from, to int) {
	t.Helper()
	for i := from; i <= to; i++ {
		if err := c.StoreLog(ctx, fmt.Sprintf("%s-%06d", src, i), src, h(i)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckpointChain(t *testing.T) {
	c := &LogContract{}
	ctx := newCtx()
	seed(t, c, ctx, "web", 1, 7)
	seed(t, c, ctx, "db", 1, 3) // another source must never leak into web's checkpoints

	cp1, err := c.SealCheckpoint(ctx, "web", "web-000001", "web-000004")
	if err != nil {
		t.Fatal(err)
	}
	if cp1.Seq != 1 || cp1.Count != 4 || cp1.PrevHash != zeroHash || cp1.Hash != checkpointHash(cp1) {
		t.Fatalf("bad first checkpoint: %+v", cp1)
	}
	// the root is exactly what an auditor computes from the file
	want := merkleRoot([]BatchEntry{{"web-000001", h(1)}, {"web-000002", h(2)}, {"web-000003", h(3)}, {"web-000004", h(4)}})
	if cp1.MerkleRoot != want {
		t.Fatal("merkle root differs from the client-side computation")
	}

	// overlap and unknown ends are refused
	_, err = c.SealCheckpoint(ctx, "web", "web-000004", "web-000006")
	wantErr(t, err, "must start after it")
	_, err = c.SealCheckpoint(ctx, "web", "web-000005", "web-000099")
	wantErr(t, err, "last record web-000099 not found")

	cp2, err := c.SealCheckpoint(ctx, "web", "web-000005", "web-000007")
	if err != nil {
		t.Fatal(err)
	}
	if cp2.Seq != 2 || cp2.Count != 3 || cp2.PrevHash != cp1.Hash {
		t.Fatalf("bad second checkpoint: %+v", cp2)
	}

	rep, err := c.VerifyCheckpoints(ctx, "web", 0, 0)
	if err != nil || !rep.Valid || rep.Checkpoints != 2 || rep.Records != 7 || rep.HeadSeq != 2 || rep.HeadHash != cp2.Hash {
		t.Fatalf("chain should verify: %+v %v", rep, err)
	}
	latest, err := c.GetLatestCheckpoint(ctx, "web")
	if err != nil || latest.Seq != 2 {
		t.Fatalf("latest: %+v %v", latest, err)
	}
	list, err := c.ListCheckpoints(ctx, "web", 0, 0)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %d %v", len(list), err)
	}
	if _, err := c.GetLatestCheckpoint(ctx, "db"); err == nil {
		t.Fatal("db has no checkpoint")
	}
}

// Someone edits or removes a record directly in the state database: the checkpoint notices.
func TestCheckpointDetectsStateTampering(t *testing.T) {
	c := &LogContract{}
	ctx := newCtx()
	seed(t, c, ctx, "web", 1, 6)
	if _, err := c.SealCheckpoint(ctx, "web", "web-000001", "web-000003"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SealCheckpoint(ctx, "web", "web-000004", "web-000006"); err != nil {
		t.Fatal(err)
	}

	orig := ctx.stub.state["web-000005"]
	ctx.stub.state["web-000005"] = []byte(strings.Replace(string(orig), h(5), h(999), 1))
	rep, _ := c.VerifyCheckpoints(ctx, "web", 0, 0)
	if rep.Valid || rep.BadSeq != 2 || !strings.Contains(rep.Problem, "Merkle root") {
		t.Fatalf("edited record not detected: %+v", rep)
	}
	ctx.stub.state["web-000005"] = orig

	delete(ctx.stub.state, "web-000002")
	rep, _ = c.VerifyCheckpoints(ctx, "web", 0, 0)
	if rep.Valid || rep.BadSeq != 1 || !strings.Contains(rep.Problem, "covers 3 records but 2") {
		t.Fatalf("deleted record not detected: %+v", rep)
	}
}

func TestInclusionProof(t *testing.T) {
	c := &LogContract{}
	ctx := newCtx()
	for _, n := range []int{1, 2, 3, 5, 8, 13} { // odd and even tree shapes
		src := fmt.Sprintf("s%d", n)
		seed(t, c, ctx, src, 1, n)
		cp, err := c.SealCheckpoint(ctx, src, src+"-000001", fmt.Sprintf("%s-%06d", src, n))
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= n; i++ {
			id := fmt.Sprintf("%s-%06d", src, i)
			p, err := c.ProveLog(ctx, src, 1, id)
			if err != nil {
				t.Fatal(err)
			}
			// what an auditor does with the proof
			x := leafHash(p.ID, p.Hash)
			for _, st := range p.Path {
				if st.Left {
					x = nodeHash(st.Hash, x)
				} else {
					x = nodeHash(x, st.Hash)
				}
			}
			if x != cp.MerkleRoot || p.Root != cp.MerkleRoot || p.Hash != h(i) {
				t.Fatalf("proof for %s (n=%d) does not reach the root", id, n)
			}
		}
	}
	_, err := c.ProveLog(ctx, "s5", 1, "s5-000009")
	wantErr(t, err, "not covered")
}

func TestRolesForSealAndAudit(t *testing.T) {
	c := &LogContract{}
	ctx := newCtx()
	seed(t, c, ctx, "web", 1, 3)

	ctx.msp = "Org2MSP"
	_, err := c.SealCheckpoint(ctx, "web", "web-000001", "web-000003")
	wantErr(t, err, "only Org1MSP may seal")

	ctx.msp = "Org1MSP"
	cp, err := c.SealCheckpoint(ctx, "web", "web-000001", "web-000003")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.RecordAudit(ctx, "web", 1, "PASS", "", "")
	wantErr(t, err, "cannot audit itself")

	ctx.msp = "Org2MSP"
	_, err = c.RecordAudit(ctx, "web", 1, "MAYBE", "", "")
	wantErr(t, err, "PASS or FAIL")
	_, err = c.RecordAudit(ctx, "web", 9, "PASS", "", "")
	wantErr(t, err, "checkpoint 9 of web not found")
	a, err := c.RecordAudit(ctx, "web", 1, "PASS", hashA, "weekly review")
	if err != nil || a.Auditor != "Org2MSP" || a.CheckpointHash != cp.Hash {
		t.Fatalf("audit: %+v %v", a, err)
	}
	ctx.msp = "Org3MSP"
	if _, err := c.RecordAudit(ctx, "web", 1, "FAIL", "", "line 2 differs in our copy"); err != nil {
		t.Fatal(err)
	}

	audits, err := c.GetAudits(ctx, "web", 1)
	if err != nil || len(audits) != 2 || audits[0].Result != "PASS" || audits[1].Auditor != "Org3MSP" {
		t.Fatalf("audits: %+v %v", audits, err)
	}
	none, err := c.GetAudits(ctx, "web", 2)
	if err != nil || none == nil || len(none) != 0 {
		t.Fatalf("no audits must be an empty list, got %v %v", none, err)
	}
	// checkpoints and audits are not log records
	if ok, _ := c.LogExists(ctx, "web-000001"); !ok {
		t.Fatal("record lost")
	}
}
