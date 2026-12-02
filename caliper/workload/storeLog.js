'use strict';
// Each Caliper transaction = one log line: hash a fake line and call StoreLog.
// IDs include a run id + worker + counter so every run writes new keys (StoreLog refuses overwrites).
const crypto = require('crypto');
const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

const levels = ['INFO', 'INFO', 'INFO', 'WARN', 'ERROR'];
const msgs = ['http GET /api/orders status=200', 'auth login ok user=alice', 'auth login failed user=guest', 'app job backup finished', 'app db query timeout'];

class StoreLog extends WorkloadModuleBase {
  async initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext) {
    await super.initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext);
    this.runId = process.env.RUN_ID || Date.now().toString(36);
    this.n = 0;
  }

  async submitTransaction() {
    this.n++;
    const line = `${new Date().toISOString()} ${levels[this.n % levels.length]} ${msgs[this.n % msgs.length]} n=${this.n}`;
    const id = `caliper-${this.runId}-r${this.roundIndex}-w${this.workerIndex}-${String(this.n).padStart(7, '0')}`;
    return this.sutAdapter.sendRequests({
      contractId: 'logcc',
      contractFunction: 'StoreLog',
      contractArguments: [id, 'caliper', crypto.createHash('sha256').update(line).digest('hex')],
      invokerIdentity: 'User1',
      readOnly: false,
    });
  }
}

module.exports.createWorkloadModule = () => new StoreLog();
