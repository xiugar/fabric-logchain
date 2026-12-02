'use strict';
// Read benchmark: each worker first stores a few records (setup, not measured),
// then the measured transactions call VerifyLog on random ones (query, no block needed).
const crypto = require('crypto');
const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class VerifyLog extends WorkloadModuleBase {
  async initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext) {
    await super.initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext);
    const runId = process.env.RUN_ID || Date.now().toString(36);
    this.records = [];
    const seeds = roundArguments.seeds || 10;
    for (let i = 0; i < seeds; i++) {
      const id = `caliper-${runId}-verify-w${workerIndex}-${i}`;
      const hash = crypto.createHash('sha256').update(id).digest('hex');
      await this.sutAdapter.sendRequests({
        contractId: 'logcc', contractFunction: 'StoreLog',
        contractArguments: [id, 'caliper', hash], invokerIdentity: 'User1', readOnly: false,
      });
      this.records.push({ id, hash });
    }
  }

  async submitTransaction() {
    const r = this.records[Math.floor(Math.random() * this.records.length)];
    return this.sutAdapter.sendRequests({
      contractId: 'logcc', contractFunction: 'VerifyLog',
      contractArguments: [r.id, r.hash], invokerIdentity: 'User1', readOnly: true,
    });
  }
}

module.exports.createWorkloadModule = () => new VerifyLog();
