// Opens a Fabric Gateway connection to net3.
//
//   ORG=1 (default)  Org1 = the company: User1@org1 via peer0.org1. May write and verify.
//   ORG=2 / ORG=3    the auditors: their own user, through their OWN peer. Verify only.
//
// A client only ever talks to its own org's peers. For a write, that peer's gateway
// finds the other orgs' peers itself and collects the 2-of-3 endorsements.
//
// Fallback: Org1 has two peers. If the one in use is unreachable, the call is
// retried on the next one, so logging survives the loss of peer0.org1.
const grpc = require('@grpc/grpc-js');
const { connect, signers } = require('@hyperledger/fabric-gateway');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const N = Number(process.env.ORG || 1);
const PEERS = {
  1: [['peer0', 7051], ['peer1', 8051]],   // primary, then backup
  2: [['peer0', 9051]],
  3: [['peer0', 11051]],
}[N];
if (!PEERS) throw new Error('ORG must be 1, 2 or 3');
const DOMAIN = `org${N}.sugar.com`;
const MSP_ID = `Org${N}MSP`;
const ORG_DIR = path.join(process.env.HOME, 'fabric-log/net3/organizations/peerOrganizations', DOMAIN);
const CHANNEL = process.env.CHANNEL || 'logchannel';
const CHAINCODE = process.env.CHAINCODE || 'logcc';
const UNAVAILABLE = 14;   // gRPC status: could not reach the peer at all

const firstFile = (dir) => path.join(dir, fs.readdirSync(dir)[0]);

function dial([name, port], identity, signer) {
  const host = `${name}.${DOMAIN}`;
  const tlsCA = fs.readFileSync(path.join(ORG_DIR, `peers/${host}/tls/ca.crt`));
  // TLS to our peer; the cert says peerX.orgN.sugar.com, we dial localhost
  const client = new grpc.Client(`localhost:${port}`, grpc.credentials.createSsl(tlsCA),
    { 'grpc.ssl_target_name_override': host });
  const gateway = connect({
    client, identity, signer,
    evaluateOptions: () => ({ deadline: Date.now() + 5000 }),
    endorseOptions: () => ({ deadline: Date.now() + 15000 }),
    submitOptions: () => ({ deadline: Date.now() + 5000 }),
    commitStatusOptions: () => ({ deadline: Date.now() + 60000 }),
  });
  return { host, contract: gateway.getNetwork(CHANNEL).getContract(CHAINCODE), close: () => { gateway.close(); client.close(); } };
}

function open() {
  const msp = path.join(ORG_DIR, `users/User1@${DOMAIN}/msp`);
  const identity = { mspId: MSP_ID, credentials: fs.readFileSync(firstFile(path.join(msp, 'signcerts'))) };  // our certificate
  const signer = signers.newPrivateKeySigner(                                                                // every transaction is signed with our key
    crypto.createPrivateKey(fs.readFileSync(firstFile(path.join(msp, 'keystore')))));

  // One connection per peer, opened on first use and kept until close().
  // (Calls run in parallel, so a connection is never closed while others may still be using it.)
  const conns = PEERS.map(() => null);
  const get = (i) => (conns[i] ||= dial(PEERS[i], identity, signer));
  let idx = 0;   // the peer currently in use

  // Run a call on the current peer; if that peer is unreachable, move to the next one and retry.
  async function withFallback(call) {
    for (let tries = 0; ; tries++) {
      const mine = idx;
      try {
        return await call(get(mine).contract);
      } catch (err) {
        if (err.code !== UNAVAILABLE || tries >= PEERS.length - 1) throw err;
        // Many calls can fail at the same moment: only the first one switches, the rest just retry.
        if (idx === mine) {
          idx = (mine + 1) % PEERS.length;
          console.error(`[fallback] ${get(mine).host} unreachable -> switching to ${get(idx).host}`);
        }
      }
    }
  }

  // Same method names as a fabric-gateway Contract, so callers do not change.
  const contract = {
    evaluateTransaction: (...a) => withFallback((c) => c.evaluateTransaction(...a)),
    submitTransaction: (...a) => withFallback((c) => c.submitTransaction(...a)),
    submitAsync: (...a) => withFallback((c) => c.submitAsync(...a)),
  };
  return { contract, mspId: MSP_ID, get peer() { return get(idx).host; }, close: () => conns.forEach((c) => c && c.close()) };
}

module.exports = { open };
