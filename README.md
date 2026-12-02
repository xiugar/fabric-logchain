# fabric-logchain

Tamper-evident log storage on **Hyperledger Fabric**. Log shippers hash each log line
(SHA-256) and anchor only the fingerprint on a permissioned blockchain shared by three
organisations. Any later edit, deletion or insertion in the original log file can then be
detected and proven by any member org, while the raw log content never leaves its owner.

Bachelor's thesis project (lab environment; all credentials are Fabric lab defaults).

## Layout

| Path | What it is |
|---|---|
| `net3/` | 3-org Raft network (`*.sugar.com`): compose files, `configtx.yaml`, CA enrolment & helper scripts |
| `logcc3/` | **Current chaincode (Go)**: write-once records, batch store/verify, paginated audit queries, history, Merkle checkpoints |
| `logcc2/`, `mychaincode/`, `logchain/` | Earlier chaincode / client iterations, kept for history |
| `shipper/` | Node.js log shipper + synthetic log producer (attack scenarios: brute force, insider, …) |
| `api/` | Small REST API over the chaincode (optional `x-api-key`) |
| `monitor/` | Network monitor dashboard (`:7777`) |
| `explorer/` | Ledger explorer & tamper-verification UI (`:7778`) |
| `caliper/` | Hyperledger Caliper benchmarks and reports |
| `sample-logs/` | Synthetic sample logs (auth, nginx, ERP) |

## Quick start (outline)

1. Install Fabric binaries & images (`curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh && ./install-fabric.sh docker binary samples`) — expects `fabric-samples/` next to `net3/`.
2. Start the CAs, enrol identities and bring up the network from `net3/` (`compose/`, `scripts/registerEnroll.sh`).
3. Package & deploy `logcc3` to the channel.
4. `cd shipper && npm install`, then ship logs; open the explorer at http://127.0.0.1:7778 to verify.

Crypto material (`organizations/`, keystores), `node_modules/` and Go `vendor/` directories are
generated locally and intentionally not committed.
