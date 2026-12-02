# Blockchain дээр суурилсан лог систем

Hyperledger Fabric болон Caliper ашигласан бакалавар судалгааны ажил юм. Бүх тохиргоо болон кодуудыг өөрийн төхөөрөмж дээрээ хийсэн бөгөөд 
өөрөөр нэмэлт сервер төхөөрөмж шаардлагагүй болно.

## Layout

| Path | What it is |
|---|---|
| `net3/` | 3-org Raft сүлжээ (`*.sugar.com`): compose files, `configtx.yaml`,  |
| `logcc3/` | **Эцсийн байдлаар ашиглаж байгаа chaincode (Go)**: write-once records, batch store/verify, paginated audit queries, history, Merkle checkpoints |
| `logcc2/`, `mychaincode/`, `logchain/` | Туршилтын явцад ашигласан chaincode / client iterations, өөрчлөлт болон сайжруулалтыг харуулахын тулд оруулсан |
| `shipper/` | Node.js ашигласан лог үүсгэгч болон зөөвөрлөх скриптүүд (attack scenarios: brute force, insider, …) |
| `api/` | Small REST API over the chaincode (optional `x-api-key`) |
| `monitor/` | Сүлжээг хянахад ашигласан dashboard(claude.ai ашиглан гаргасан болно) (`:7777`) |
| `explorer/` | Ledger дотор юу болж байгаа болон баталгаажуулалтыг UI болгон харуулж байгаа юм. (Мөн адил claude.ai-ийн тусламжтайгаар гаргасан) (`:7778`) |
| `caliper/` | Hyperledger Caliper benchmarks and reports |
| `sample-logs/` | Synthetic sample logs (auth, nginx, ERP) |

## Quick start (outline)

1. Install Fabric binaries & images (`curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh && ./install-fabric.sh docker binary samples`) — expects `fabric-samples/` next to `net3/`.
2. Start the CAs, enrol identities and bring up the network from `net3/` (`compose/`, `scripts/registerEnroll.sh`).
3. Package & deploy `logcc3` to the channel.
4. `cd shipper && npm install`, then ship logs; open the explorer at http://127.0.0.1:7778 to verify.
