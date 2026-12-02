package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// LogContract stores a fingerprint (SHA-256) of each log line on the ledger.
// The raw log stays in the company's own storage; only the hash goes on-chain,
// so no account numbers or usernames are shared with the other orgs.
type LogContract struct {
	contractapi.Contract
}

// LogRecord is what we save in the world state (CouchDB) under key = ID.
type LogRecord struct {
	ID        string `json:"id"`        // e.g. "erp-000001"
	Source    string `json:"source"`    // which system produced the log
	Hash      string `json:"hash"`      // SHA-256 of the raw log line, hex
	Submitter string `json:"submitter"` // MSP of who submitted it, e.g. Org1MSP
	Timestamp string `json:"timestamp"` // time of the transaction (set by the client, signed)
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// StoreLog records a log fingerprint. It refuses to overwrite an existing ID:
// without this check, anyone could "fix" an old record with a new PutState.
func (c *LogContract) StoreLog(ctx contractapi.TransactionContextInterface, id, source, hash string) error {
	if id == "" || source == "" {
		return fmt.Errorf("id and source are required")
	}
	if !sha256Hex.MatchString(hash) {
		return fmt.Errorf("hash must be 64 lowercase hex chars (SHA-256)")
	}

	existing, err := ctx.GetStub().GetState(id)
	if err != nil {
		return fmt.Errorf("read state: %v", err)
	}
	if existing != nil {
		return fmt.Errorf("log %s already exists - records cannot be changed", id)
	}

	// Who is calling? The peer has already checked the signature, so this is trustworthy.
	msp, err := ctx.GetClientIdentity().GetMSPID()
	if err != nil {
		return fmt.Errorf("get submitter: %v", err)
	}

	// Never use time.Now() in chaincode: every endorsing peer would get a
	// different value and the endorsements would not match.
	ts, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return fmt.Errorf("get tx time: %v", err)
	}

	rec := LogRecord{
		ID:        id,
		Source:    source,
		Hash:      hash,
		Submitter: msp,
		Timestamp: ts.AsTime().UTC().Format(time.RFC3339),
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return ctx.GetStub().PutState(id, b)
}

// GetLog returns one stored record.
func (c *LogContract) GetLog(ctx contractapi.TransactionContextInterface, id string) (*LogRecord, error) {
	b, err := ctx.GetStub().GetState(id)
	if err != nil {
		return nil, fmt.Errorf("read state: %v", err)
	}
	if b == nil {
		return nil, fmt.Errorf("log %s not found", id)
	}
	var rec LogRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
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
