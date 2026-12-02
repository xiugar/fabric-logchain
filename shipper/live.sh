#!/bin/zsh
# Live demo: new log lines -> shipper reads and hashes them -> chaincode StoreLog -> new blocks.
#   ./live.sh [events]     default 180 events, one per second (about 3 minutes). Ctrl+C stops it.
# Every run uses a new source. Its records stay on the ledger for good.
# Watch it at http://127.0.0.1:7778/#blocks
cd "${0:A:h}"
EVENTS=${1:-180}
[[ $EVENTS == <1-1800> ]] || { echo "usage: ./live.sh [events, 1-1800]"; exit 1; }
SRC=live-$(date +%m%d-%H%M%S)
DIR=live/$SRC
LOG=$DIR/db.log
mkdir -p $DIR && touch $LOG
cleanup() { kill $PRODUCER $SHIPPER $TAIL 2>/dev/null; }
trap cleanup EXIT
trap 'exit 130' INT TERM

echo "source: $SRC   log file: $PWD/$LOG   events: $EVENTS"
echo "lines with a date = new log line,  'stored' = chaincode StoreLog is in a block"
echo
node producer.js --dir $DIR --rate 1 --count $EVENTS --scenario insider --at 20 > $DIR/producer.out & PRODUCER=$!
tail -n +1 -f $LOG & TAIL=$!
node shipper.js ship $LOG $SRC --follow & SHIPPER=$!

count() { wc -l < $LOG | tr -d ' '; }
shipped() { cat $LOG.$SRC.shipped 2>/dev/null || echo 0; }
while kill -0 $PRODUCER 2>/dev/null; do
  kill -0 $SHIPPER 2>/dev/null || { echo "shipper stopped early: $(shipped) of $(count) lines recorded"; exit 1; }
  sleep 1
done
# no more new lines: give the shipper time to record the last ones
for i in {1..60}; do [[ $(shipped) == $(count) ]] && break; sleep 1; done
cleanup; wait 2>/dev/null
echo
echo "$(shipped) of $(count) lines recorded. Org2 checks the file against the ledger (chaincode VerifyLog):"
ORG=2 node shipper.js verify $LOG $SRC
