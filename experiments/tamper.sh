#!/bin/zsh
# Tamper-detection experiment for the report (chapter 4).
#   ./tamper.sh            -> experiments/run-<time>/  (log files, variants, results.txt)
# Steps: produce logs -> Org1 ships hashes -> attacker edits copies -> Org2/Org3 verify,
# access-control tests, checkpoint seal + Merkle check, audit record.
set -u
cd "${0:A:h}"
EXP=$PWD
SH=$HOME/fabric-log/shipper
STAMP=$(date +%Y%m%d%H%M%S)
SRC=exp-$STAMP
D=$EXP/run-$STAMP
mkdir -p $D/orig
exec > >(tee $D/results.txt) 2>&1

say() { print "\n=== $*"; }

say "1. Producer: insider scenario, 40 events"
node $SH/producer.js --dir $D/orig --scenario insider --rate 20 --at 0 --count 40 > $D/producer.out
cp $D/orig/db.log $D/original.log
wc -l < $D/original.log | xargs echo "db.log lines:"
grep -n -i "audit\|UPDATE\|DELETE\|TRUNCATE\|balance" $D/original.log | head -5

say "2. Org1 ships the hashes (source $SRC)"
ORG=1 node $SH/shipper.js ship $D/original.log $SRC | tail -2
N=$(wc -l < $D/original.log | tr -d ' ')

say "3. Attacker makes modified copies"
cp $D/original.log $D/A-control.log
awk 'NR==5{sub(/orders@shop/,"backup@shop")}1' $D/original.log > $D/B-edit.log
awk 'NR!=10' $D/original.log > $D/C-delete-middle.log
head -n $((N-3)) $D/original.log > $D/D-truncate-tail.log
awk '{print} NR==7{print substr($0,1,40) " LOG:  checkpoint complete"}' $D/original.log > $D/E-insert.log
awk 'NR==3{l3=$0; next} NR==4{print; print l3; next}1' $D/original.log > $D/F-swap.log
for f in $D/[A-F]-*.log; do print "$(basename $f): $(wc -l < $f | tr -d ' ') lines, differs from original: $(cmp -s $f $D/original.log && echo no || echo yes)"; done

say "4. Line-by-line verification by Org2 (internal audit) on its own peer"
for f in $D/[A-F]-*.log; do
  print -- "--- $(basename $f)"
  ORG=2 node $SH/shipper.js verify $f $SRC | grep -v "^$" | sed -n '1,6p;$p' | sort -u
  cp $SH/reports/verify-$SRC.json $D/verify-$(basename $f .log).json
done
print -- "--- B-edit.log checked by Org3 (external auditor)"
ORG=3 node $SH/shipper.js verify $D/B-edit.log $SRC | tail -2

say "5. Access control"
print "5a. Org2 tries to write a record:"
ORG=2 node $EXP/cc.js submit StoreLog $SRC-999999 $SRC $(print -n fake | shasum -a 256 | cut -d' ' -f1)
print "5b. Org1 tries to overwrite line 5 with the edited line's hash:"
ORG=1 node $EXP/cc.js submit StoreLog $SRC-000005 $SRC $(sed -n 5p $D/B-edit.log | tr -d '\n' | shasum -a 256 | cut -d' ' -f1)
print "5c. History of $SRC-000005 (written exactly once):"
ORG=2 node $EXP/cc.js eval GetLogHistory $SRC-000005 | grep -c "isDelete" | xargs echo "writes:"
print "5d. Org1 tries to endorse alone (only peer0.org1, MAJORITY policy needs 2 of 3):"
(
  export PATH=$HOME/fabric-log/fabric-samples/bin:$PATH
  source $HOME/fabric-log/net3/scripts/setOrg.sh >/dev/null; setOrg 1 >/dev/null
  export CORE_PEER_MSPCONFIGPATH=$NET/org1.sugar.com/users/User1@org1.sugar.com/msp
  H=$(print -n solo | shasum -a 256 | cut -d' ' -f1)
  peer chaincode invoke -o $ORDERER_ADDR --ordererTLSHostnameOverride $ORDERER_HOST --tls --cafile $ORDERER_CA \
    -C logchannel -n logcc --peerAddresses localhost:7051 --tlsRootCertFiles $CORE_PEER_TLS_ROOTCERT_FILE \
    -c "{\"function\":\"StoreLog\",\"Args\":[\"$SRC-solo\",\"$SRC\",\"$H\"]}" --waitForEvent 2>&1 | grep -o "status ([A-Z_]*)\|committed with status.*\|Error.*" | head -2
  print "record $SRC-solo on ledger afterwards:"
)
ORG=2 node $EXP/cc.js eval LogExists $SRC-solo

say "6. Checkpoint: Org1 seals lines 1..$N into one Merkle root"
FIRST=$SRC-000001; LAST=$SRC-$(printf %06d $N)
ORG=1 node $EXP/cc.js submit SealCheckpoint $SRC $FIRST $LAST > $D/checkpoint.json
grep -E '"(seq|count|merkleRoot|prevHash|hash)"' $D/checkpoint.json
ROOT=$(node -e "console.log(require('$D/checkpoint.json').merkleRoot)")
print "6a. Org2 verifies the checkpoint chain on-chain:"
ORG=2 node $EXP/cc.js eval VerifyCheckpoints $SRC 1 0 | grep -E '"(valid|checkpoints|records|problem)"'
print "6b. Auditor rebuilds the Merkle root from each file:"
for f in $D/[A-F]-*.log; do node $EXP/merkle.js $f $SRC $ROOT; done
print "6c. Inclusion proof for line 5 (ProveLog) checked off-chain:"
ORG=3 node $EXP/cc.js eval ProveLog $SRC 1 $SRC-000005 > $D/proof.json
node $EXP/merkle.js --path $D/proof.json
print "6d. Org1 tries to seal an overlapping range again:"
ORG=1 node $EXP/cc.js submit SealCheckpoint $SRC $FIRST $LAST

say "7. Audit verdicts on the ledger"
EV=$(shasum -a 256 $D/verify-A-control.json | cut -d' ' -f1)
ORG=2 node $EXP/cc.js submit RecordAudit $SRC 1 PASS $EV "internal audit: control copy verified" | grep -E '"(auditor|result)"'
ORG=3 node $EXP/cc.js submit RecordAudit $SRC 1 PASS "" "external audit" | grep -E '"(auditor|result)"'
print "7a. Org1 tries to audit itself:"
ORG=1 node $EXP/cc.js submit RecordAudit $SRC 1 PASS "" "self audit"
print "\ndone: $D"
