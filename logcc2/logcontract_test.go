package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hyperledger/fabric-chaincode-go/v2/pkg/cid"
	"github.com/hyperledger/fabric-chaincode-go/v2/shim"
	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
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
