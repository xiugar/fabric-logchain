package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// logcc v3 - tamper-evident log fingerprints for the 3-org net3+ network.
//
// Design rules (same as v1, kept on purpose):
//   - Only the SHA-256 of a log line goes on-chain. The raw line (account numbers,
//     usernames, IPs) never leaves the company that produced it.
//   - One record = one key. Records are independent, so many clients can write in
//     parallel without MVCC conflicts. There is no per-source "head" key: the
//     blockchain itself is the hash chain that makes old records immutable.
//   - A record can be written exactly once. No update, no delete function exists.
//
// New in v2:
//   - StoreLogBatch : many fingerprints in one transaction (one endorsement, one block slot)
//   - VerifyBatch   : check many lines in one query, tells TAMPERED from MISSING
//   - GetLogsBySource : paginated audit listing by source + time window (CouchDB index)
//   - GetLogHistory : every write ever made to a key - proof it was written once
//   - LogExists, txId on every record, input limits, "LogStored" chaincode event
//   - Only Org1MSP (the log producer) may write; every org can read and verify
//
// New in v3 (checkpoint.go):
//   - SealCheckpoint : Org1 seals a range of records into a chained Merkle root -
//     proves a whole log is complete and in order, not just each line on its own
//   - VerifyCheckpoints, ProveLog, GetCheckpoint, GetLatestCheckpoint, ListCheckpoints
//   - RecordAudit / GetAudits : Org2 and Org3 put their audit verdict on the ledger
//
// Roles: Org1 writes and seals. Org2 and Org3 verify and audit. Everyone reads.
//
// StoreLog / GetLog / VerifyLog keep their v1 signatures, so the shipper, the REST
// API and the Caliper workloads work unchanged, and v1 records stay readable.
type LogContract struct {
	contractapi.Contract
}

// LogRecord is what we save in the world state (CouchDB) under key = ID.
type LogRecord struct {
	ID        string `json:"id"`        // e.g. "erp-000001"
	Source    string `json:"source"`    // which system produced the log
	Hash      string `json:"hash"`      // SHA-256 of the raw log line, hex
	Submitter string `json:"submitter"` // MSP of who submitted it, e.g. Org1MSP
	Timestamp string `json:"timestamp"` // transaction time, RFC3339 UTC
	TxID      string `json:"txId"`      // transaction that wrote it ("" on v1 records)
}

// BatchEntry is one element of the JSON array given to StoreLogBatch / VerifyBatch.
type BatchEntry struct {
	ID   string `json:"id"`
	Hash string `json:"hash"`
}

// VerifyResult is the answer for one entry of VerifyBatch.
type VerifyResult struct {
	ID     string `json:"id"`
	Status string `json:"status"` // OK | TAMPERED | MISSING
}

// LogPage is one page of GetLogsBySource. Pass Bookmark back in to get the next page.
type LogPage struct {
	Records  []*LogRecord `json:"records"`
	Fetched  int          `json:"fetched"`
	Bookmark string       `json:"bookmark"`
}

// HistoryEntry is one write to a key, as kept by the peer's history database.
type HistoryEntry struct {
	TxID      string     `json:"txId"`
	Timestamp string     `json:"timestamp"`
	IsDelete  bool       `json:"isDelete"`
	Record    *LogRecord `json:"record,omitempty" metadata:",optional"`
}

// StoredEvent is the payload of the "LogStored" chaincode event (one per transaction).
type StoredEvent struct {
	Source    string `json:"source"`
	Submitter string `json:"submitter"`
	Count     int    `json:"count"`
	FirstID   string `json:"firstId"`
	LastID    string `json:"lastId"`
	TxID      string `json:"txId"`
}

const (
	maxBatch    = 500 // entries per StoreLogBatch / VerifyBatch
	maxPageSize = 200
	defPageSize = 50

	StatusOK       = "OK"
	StatusTampered = "TAMPERED"
	StatusMissing  = "MISSING"
)

var (
	sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	validID   = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	validSrc  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// writerMSP is the only organisation allowed to write records (the log producer).
const writerMSP = "Org1MSP"

// ---------------------------------------------------------------- writes

// StoreLog records one log fingerprint. It refuses to overwrite an existing ID:
// without this check, anyone could "fix" an old record with a new PutState.
func (c *LogContract) StoreLog(ctx contractapi.TransactionContextInterface, id, source, hash string) error {
	return c.store(ctx, source, []BatchEntry{{ID: id, Hash: hash}})
}

// StoreLogBatch records many fingerprints of one source in a single transaction.
// entriesJSON is a JSON array: [{"id":"erp-000001","hash":"<sha256 hex>"}, ...]
// All-or-nothing: if any entry is invalid or already exists, nothing is written.
// Returns how many records were stored.
func (c *LogContract) StoreLogBatch(ctx contractapi.TransactionContextInterface, source, entriesJSON string) (int, error) {
	entries, err := parseEntries(entriesJSON)
	if err != nil {
		return 0, err
	}
	if err := c.store(ctx, source, entries); err != nil {
		return 0, err
	}
	return len(entries), nil
}

func (c *LogContract) store(ctx contractapi.TransactionContextInterface, source string, entries []BatchEntry) error {
	stub := ctx.GetStub()

	// Who is calling? The peer has already checked the signature, so this is trustworthy.
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return fmt.Errorf("get submitter: %v", err)
	}
	// Roles: Org1 (the company) produces logs; Org2 and Org3 are auditors and only verify.
	// The rule lives here, in code every org approved, not in a client that could be bypassed.
	if msp != writerMSP {
		return fmt.Errorf("only %s may store logs - %s can read and verify", writerMSP, msp)
	}

	if !validSrc.MatchString(source) {
		return fmt.Errorf("source is required and must be 1-64 chars of letters, digits, _ . -")
	}
	// Validate everything before the first write, so a bad entry costs no state reads.
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if !validID.MatchString(e.ID) {
			return fmt.Errorf("id %q is required and must be 1-128 chars of letters, digits, _ . : -", e.ID)
		}
		if !sha256Hex.MatchString(e.Hash) {
			return fmt.Errorf("hash of %s must be 64 lowercase hex chars (SHA-256)", e.ID)
		}
		// GetState does not see writes made earlier in the same transaction,
		// so duplicates inside one batch have to be caught here.
		if seen[e.ID] {
			return fmt.Errorf("log %s already exists - it appears twice in this batch", e.ID)
		}
		seen[e.ID] = true
	}

	// Never use time.Now() in chaincode: every endorsing peer would get a
	// different value and the endorsements would not match.
	ts, err := stub.GetTxTimestamp()
	if err != nil {
		return fmt.Errorf("get tx time: %v", err)
	}
	when := ts.AsTime().UTC().Format(time.RFC3339)
	txID := stub.GetTxID()

	for _, e := range entries {
		// This read also goes into the read set: if two transactions race to
		// create the same ID, the second one fails validation (MVCC) at commit.
		existing, err := stub.GetState(e.ID)
		if err != nil {
			return fmt.Errorf("read state: %v", err)
		}
		if existing != nil {
			return fmt.Errorf("log %s already exists - records cannot be changed", e.ID)
		}
		b, err := json.Marshal(LogRecord{
			ID: e.ID, Source: source, Hash: e.Hash,
			Submitter: msp, Timestamp: when, TxID: txID,
		})
		if err != nil {
			return err
		}
		if err := stub.PutState(e.ID, b); err != nil {
			return fmt.Errorf("write state: %v", err)
		}
	}

	// One event per transaction (Fabric keeps only the last SetEvent). A SIEM or
	// the monitor can subscribe to it instead of polling the ledger.
	ev, err := json.Marshal(StoredEvent{
		Source: source, Submitter: msp, Count: len(entries),
		FirstID: entries[0].ID, LastID: entries[len(entries)-1].ID, TxID: txID,
	})
	if err != nil {
		return err
	}
	return stub.SetEvent("LogStored", ev)
}

// ---------------------------------------------------------------- reads

// GetLog returns one stored record.
func (c *LogContract) GetLog(ctx contractapi.TransactionContextInterface, id string) (*LogRecord, error) {
	rec, err := readRecord(ctx, id)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return nil, fmt.Errorf("log %s not found", id)
	}
	return rec, nil
}

// LogExists tells whether an ID is on the ledger, without the "not found" error.
func (c *LogContract) LogExists(ctx contractapi.TransactionContextInterface, id string) (bool, error) {
	b, err := ctx.GetStub().GetState(id)
	if err != nil {
		return false, fmt.Errorf("read state: %v", err)
	}
	return b != nil, nil
}

// VerifyLog answers: "does this hash match what was recorded?"
// An auditor re-hashes the log line from the company's storage and asks the ledger.
func (c *LogContract) VerifyLog(ctx contractapi.TransactionContextInterface, id, hash string) (bool, error) {
	rec, err := c.GetLog(ctx, id)
	if err != nil {
		return false, err
	}
	return rec.Hash == hash, nil
}

// VerifyBatch checks many lines in one query. entriesJSON has the same shape as
// for StoreLogBatch. A missing record is a result (MISSING), not an error, so one
// call can report a whole file: OK, TAMPERED (hash differs) or MISSING (never stored).
func (c *LogContract) VerifyBatch(ctx contractapi.TransactionContextInterface, entriesJSON string) ([]*VerifyResult, error) {
	entries, err := parseEntries(entriesJSON)
	if err != nil {
		return nil, err
	}
	out := make([]*VerifyResult, 0, len(entries))
	for _, e := range entries {
		rec, err := readRecord(ctx, e.ID)
		if err != nil {
			return nil, err
		}
		status := StatusOK
		switch {
		case rec == nil:
			status = StatusMissing
		case rec.Hash != e.Hash:
			status = StatusTampered
		}
		out = append(out, &VerifyResult{ID: e.ID, Status: status})
	}
	return out, nil
}

// GetLogsBySource lists the records of one source, oldest first, optionally limited
// to a time window (RFC3339 UTC, e.g. "2026-11-11T00:00:00Z"; "" = no limit).
// pageSize 0 = 50, max 200. Pass the returned bookmark to fetch the next page;
// an empty page means the end. Needs CouchDB (uses the sourceTs index). Query only.
func (c *LogContract) GetLogsBySource(ctx contractapi.TransactionContextInterface, source, fromTs, toTs string, pageSize int, bookmark string) (*LogPage, error) {
	if !validSrc.MatchString(source) {
		return nil, fmt.Errorf("source is required and must be 1-64 chars of letters, digits, _ . -")
	}
	if pageSize <= 0 {
		pageSize = defPageSize
	}
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}
	// checkpoints and audit lists also carry a "source": only plain records have no docType
	selector := map[string]any{"source": source, "docType": map[string]any{"$exists": false}}
	window := map[string]string{}
	for op, v := range map[string]string{"$gte": fromTs, "$lte": toTs} {
		if v == "" {
			continue
		}
		if _, err := time.Parse(time.RFC3339, v); err != nil {
			return nil, fmt.Errorf("time %q must be RFC3339, e.g. 2026-11-11T00:00:00Z", v)
		}
		window[op] = v
	}
	if len(window) > 0 {
		selector["timestamp"] = window
	}
	query, err := json.Marshal(map[string]any{
		"selector":  selector,
		"sort":      []map[string]string{{"source": "asc"}, {"timestamp": "asc"}},
		"use_index": []string{"_design/sourceTsDoc", "sourceTs"},
	})
	if err != nil {
		return nil, err
	}

	it, meta, err := ctx.GetStub().GetQueryResultWithPagination(string(query), int32(pageSize), bookmark)
	if err != nil {
		return nil, fmt.Errorf("query: %v", err)
	}
	defer it.Close()

	page := &LogPage{Records: []*LogRecord{}, Bookmark: meta.GetBookmark()}
	for it.HasNext() {
		kv, err := it.Next()
		if err != nil {
			return nil, fmt.Errorf("query: %v", err)
		}
		var rec LogRecord
		if err := json.Unmarshal(kv.Value, &rec); err != nil {
			return nil, fmt.Errorf("record %s is not valid JSON: %v", kv.Key, err)
		}
		page.Records = append(page.Records, &rec)
	}
	page.Fetched = len(page.Records)
	return page, nil
}

// GetLogHistory returns every write ever made to an ID, newest first, straight from
// the peer's history database. A healthy record has exactly one entry. More than one
// entry, or isDelete=true, means someone got a rewrite past endorsement - which this
// chaincode never allows, so it would be evidence of a rogue chaincode upgrade.
func (c *LogContract) GetLogHistory(ctx contractapi.TransactionContextInterface, id string) ([]*HistoryEntry, error) {
	it, err := ctx.GetStub().GetHistoryForKey(id)
	if err != nil {
		return nil, fmt.Errorf("read history: %v", err)
	}
	defer it.Close()

	out := []*HistoryEntry{}
	for it.HasNext() {
		mod, err := it.Next()
		if err != nil {
			return nil, fmt.Errorf("read history: %v", err)
		}
		h := &HistoryEntry{
			TxID:      mod.GetTxId(),
			Timestamp: mod.GetTimestamp().AsTime().UTC().Format(time.RFC3339),
			IsDelete:  mod.GetIsDelete(),
		}
		if !h.IsDelete {
			var rec LogRecord
			if err := json.Unmarshal(mod.GetValue(), &rec); err == nil {
				h.Record = &rec
			}
		}
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("log %s not found", id)
	}
	return out, nil
}

// GetEvaluateTransactions marks the read-only functions in the contract metadata,
// so tooling knows they should be evaluated (query) and never sent to the orderer.
func (c *LogContract) GetEvaluateTransactions() []string {
	return []string{"GetLog", "LogExists", "VerifyLog", "VerifyBatch", "GetLogsBySource", "GetLogHistory",
		"GetCheckpoint", "GetLatestCheckpoint", "ListCheckpoints", "VerifyCheckpoints", "ProveLog", "GetAudits"}
}

// ---------------------------------------------------------------- helpers

func readRecord(ctx contractapi.TransactionContextInterface, id string) (*LogRecord, error) {
	b, err := ctx.GetStub().GetState(id)
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	if b == nil {
		return nil, nil
	}
	var rec LogRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, fmt.Errorf("record %s is not valid JSON: %v", id, err)
	}
	return &rec, nil
}

func parseEntries(entriesJSON string) ([]BatchEntry, error) {
	var entries []BatchEntry
	if err := json.Unmarshal([]byte(entriesJSON), &entries); err != nil {
		return nil, fmt.Errorf("entries must be a JSON array of {id, hash}: %v", err)
	}
	if len(entries) == 0 || len(entries) > maxBatch {
		return nil, fmt.Errorf("entries must be 1-%d items, got %d", maxBatch, len(entries))
	}
	return entries, nil
}
