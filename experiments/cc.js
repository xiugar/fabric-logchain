#!/usr/bin/env node
// Call one logcc function as ORG=1|2|3 and print the result as JSON.
//   ORG=2 node cc.js eval VerifyCheckpoints exp-db 1 0
//   ORG=1 node cc.js submit SealCheckpoint exp-db exp-db-000001 exp-db-000040
const { open } = require('../shipper/connect');
const [mode, fn, ...args] = process.argv.slice(2);
const why = (e) => e.details?.map((d) => d.message).join('; ') || e.message;
(async () => {
  const c = open();
  try {
    const out = mode === 'submit'
      ? await c.contract.submitTransaction(fn, ...args)
      : await c.contract.evaluateTransaction(fn, ...args);
    const s = Buffer.from(out).toString('utf8');
    try { console.log(JSON.stringify(JSON.parse(s), null, 2)); } catch { console.log(s || 'OK'); }
  } catch (e) {
    console.log(`REFUSED (${c.mspId}): ${why(e)}`);
    process.exitCode = 2;
  } finally { c.close(); }
})();
