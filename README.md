# Blockchain дээр суурилсан лог систем

Hyperledger Fabric болон Caliper ашигласан бакалавар судалгааны ажил юм. Бүх тохиргоо болон кодуудыг өөрийн төхөөрөмж дээрээ хийсэн бөгөөд 
өөрөөр нэмэлт сервер төхөөрөмж шаардлагагүй болно.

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
