// Connects to the test-network as Org1 User1 (override paths with env vars for other setups).
const grpc = require('@grpc/grpc-js');
const { connect, signers } = require('@hyperledger/fabric-gateway');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const NET = process.env.FABRIC_NET ||
  path.resolve(__dirname, '../../fabric-samples/test-network/organizations/peerOrganizations/org1.example.com');
const PEER_ENDPOINT = process.env.PEER_ENDPOINT || 'localhost:7051';
const PEER_HOST_ALIAS = process.env.PEER_HOST_ALIAS || 'peer0.org1.example.com';
const CHANNEL = process.env.CHANNEL || 'mychannel';
const CHAINCODE = process.env.CHAINCODE || 'logchain';

function open() {
  const user = path.join(NET, 'users/User1@org1.example.com/msp');
  const tlsCert = fs.readFileSync(path.join(NET, 'peers/peer0.org1.example.com/tls/ca.crt'));
  const credentials = fs.readFileSync(path.join(user, 'signcerts', fs.readdirSync(path.join(user, 'signcerts'))[0]));
  const privateKey = crypto.createPrivateKey(
    fs.readFileSync(path.join(user, 'keystore', fs.readdirSync(path.join(user, 'keystore'))[0])));

  const client = new grpc.Client(PEER_ENDPOINT, grpc.credentials.createSsl(tlsCert),
    { 'grpc.ssl_target_name_override': PEER_HOST_ALIAS });
  const gateway = connect({
    client,
    identity: { mspId: 'Org1MSP', credentials },
    signer: signers.newPrivateKeySigner(privateKey),
    evaluateOptions: () => ({ deadline: Date.now() + 5000 }),
    endorseOptions: () => ({ deadline: Date.now() + 15000 }),
    submitOptions: () => ({ deadline: Date.now() + 5000 }),
    commitStatusOptions: () => ({ deadline: Date.now() + 60000 }),
  });
  const contract = gateway.getNetwork(CHANNEL).getContract(CHAINCODE);
  return { contract, close: () => { gateway.close(); client.close(); } };
}

module.exports = { open };
