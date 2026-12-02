package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// LogContract stores log entries as a per-source hash chain: each entry commits
// to the previous entry's hash, so editing or deleting any entry breaks the chain.
type LogContract struct {
	contractapi.Contract
}

type LogEntry struct {
	Source   string `json:"source"`
	Seq      uint64 `json:"seq"`
	Level    string `json:"level"`
	Message  string `json:"message"`
	ClientTs string `json:"clientTs"` // timestamp reported by the log producer
	TxTs     string `json:"txTs"`     // ledger timestamp of the transaction (RFC3339Nano, UTC)
	PrevHash string `json:"prevHash"`
	Hash     string `json:"hash"`
}

type Head struct {
	Source string `json:"source"`
	Seq    uint64 `json:"seq"`
	Hash   string `json:"hash"`
}

type NewEntry struct {
	Level    string `json:"level"`
	Message  string `json:"message"`
	ClientTs string `json:"clientTs"`
}

type VerifyResult struct {
	Source   string `json:"source"`
	Valid    bool   `json:"valid"`
	Entries  uint64 `json:"entries"`
	BadSeq   uint64 `json:"badSeq"`
	Problem  string `json:"problem"`
	HeadHash string `json:"headHash"`
}

func entryKey(source string, seq uint64) string { return fmt.Sprintf("LOG~%s~%012d", source, seq) }
func headKey(source string) string              { return "HEAD~" + source }

func computeHash(e *LogEntry) string {
	// length-prefixed fields, so no field boundary can be shifted to forge a collision
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s|%d|%d:%s|%d:%s|%d:%s|%d:%s|%s",
		len(e.Source), e.Source, e.Seq,
		len(e.Level), e.Level,
		len(e.Message), e.Message,
		len(e.ClientTs), e.ClientTs,
		len(e.TxTs), e.TxTs,
		e.PrevHash)
	return hex.EncodeToString(h.Sum(nil))
}

func getHead(ctx contractapi.TransactionContextInterface, source string) (*Head, error) {
	b, err := ctx.GetStub().GetState(headKey(source))
	if err != nil {
		return nil, err
	}
	if b == nil {
		return &Head{Source: source, Seq: 0, Hash: genesisHash}, nil
	}
	var h Head
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	return &h, nil
}

// AppendBatch appends several entries for one source in a single transaction
// (one head update, so no MVCC conflicts between the entries of a batch).
// entriesJSON is a JSON array of {level,message,clientTs}. Returns the new head.
func (c *LogContract) AppendBatch(ctx contractapi.TransactionContextInterface, source string, entriesJSON string) (*Head, error) {
	if source == "" {
		return nil, fmt.Errorf("source is required")
	}
	var in []NewEntry
	if err := json.Unmarshal([]byte(entriesJSON), &in); err != nil {
		return nil, fmt.Errorf("bad entriesJSON: %w", err)
	}
	if len(in) == 0 {
		return nil, fmt.Errorf("no entries")
	}
	ts, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return nil, err
	}
	txTs := ts.AsTime().UTC().Format(time.RFC3339Nano)

	head, err := getHead(ctx, source)
	if err != nil {
		return nil, err
	}
	for _, n := range in {
		e := &LogEntry{
			Source: source, Seq: head.Seq + 1, Level: n.Level, Message: n.Message,
			ClientTs: n.ClientTs, TxTs: txTs, PrevHash: head.Hash,
		}
		e.Hash = computeHash(e)
		b, _ := json.Marshal(e)
		if err := ctx.GetStub().PutState(entryKey(source, e.Seq), b); err != nil {
			return nil, err
		}
		head = &Head{Source: source, Seq: e.Seq, Hash: e.Hash}
	}
	hb, _ := json.Marshal(head)
	if err := ctx.GetStub().PutState(headKey(source), hb); err != nil {
		return nil, err
	}
	return head, nil
}

// AppendLog appends a single entry.
func (c *LogContract) AppendLog(ctx contractapi.TransactionContextInterface, source, level, message, clientTs string) (*Head, error) {
	b, _ := json.Marshal([]NewEntry{{Level: level, Message: message, ClientTs: clientTs}})
	return c.AppendBatch(ctx, source, string(b))
}

func (c *LogContract) GetHead(ctx contractapi.TransactionContextInterface, source string) (*Head, error) {
	return getHead(ctx, source)
}

func (c *LogContract) GetLog(ctx contractapi.TransactionContextInterface, source string, seq uint64) (*LogEntry, error) {
	b, err := ctx.GetStub().GetState(entryKey(source, seq))
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, fmt.Errorf("entry %s#%d not found", source, seq)
	}
	var e LogEntry
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// GetRange returns entries with from <= seq <= to (to=0 means up to the head).
func (c *LogContract) GetRange(ctx contractapi.TransactionContextInterface, source string, from, to uint64) ([]*LogEntry, error) {
	if from == 0 {
		from = 1
	}
	end := to + 1
	if to == 0 {
		end = 1<<63 - 1
	}
	it, err := ctx.GetStub().GetStateByRange(entryKey(source, from), entryKey(source, end))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	var out []*LogEntry
	for it.HasNext() {
		kv, err := it.Next()
		if err != nil {
			return nil, err
		}
		var e LogEntry
		if err := json.Unmarshal(kv.Value, &e); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, nil
}

// VerifyChain re-hashes every entry of a source from the current world state and
// checks linkage, sequence continuity and the head pointer. Read-only: call with evaluate.
func (c *LogContract) VerifyChain(ctx contractapi.TransactionContextInterface, source string) (*VerifyResult, error) {
	head, err := getHead(ctx, source)
	if err != nil {
		return nil, err
	}
	res := &VerifyResult{Source: source, Valid: true, HeadHash: head.Hash}
	fail := func(seq uint64, msg string) (*VerifyResult, error) {
		res.Valid, res.BadSeq, res.Problem = false, seq, msg
		return res, nil
	}
	it, err := ctx.GetStub().GetStateByRange(entryKey(source, 1), entryKey(source, 1<<63-1))
	if err != nil {
		return nil, err
	}
	defer it.Close()
	prev, expect := genesisHash, uint64(1)
	for it.HasNext() {
		kv, err := it.Next()
		if err != nil {
			return nil, err
		}
		var e LogEntry
		if err := json.Unmarshal(kv.Value, &e); err != nil {
			return fail(expect, "unparseable entry")
		}
		if e.Seq != expect {
			return fail(expect, fmt.Sprintf("missing or out-of-order entry (found seq %d)", e.Seq))
		}
		if e.PrevHash != prev {
			return fail(e.Seq, "prevHash does not match previous entry")
		}
		if computeHash(&e) != e.Hash {
			return fail(e.Seq, "content does not match stored hash (entry modified)")
		}
		prev, expect = e.Hash, expect+1
		res.Entries++
	}
	if res.Entries != head.Seq || prev != head.Hash {
		return fail(res.Entries+1, "chain end does not match head (tail entries deleted?)")
	}
	return res, nil
}
