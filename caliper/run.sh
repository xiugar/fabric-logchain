#!/bin/sh
# Run the Caliper benchmark against net3. Report -> reports/report-<time>.html
# usage: ./run.sh [benchmark file]   (default benchmarks/logcc.yaml)
cd "$(dirname "$0")"
mkdir -p reports
STAMP=$(date +%Y%m%d-%H%M%S)
export RUN_ID=$STAMP                                            # unique log IDs per run
export DOCKER_HOST=unix://$HOME/.colima/default/docker.sock     # Colima's docker socket, for the resource monitor
npx caliper launch manager \
  --caliper-workspace ./ \
  --caliper-networkconfig networks/net3.yaml \
  --caliper-benchconfig "${1:-benchmarks/logcc.yaml}" \
  --caliper-flow-only-test \
  --caliper-report-path "reports/report-$STAMP.html" \
  2>&1 | tee "reports/caliper-$STAMP.log"
echo "report: $(pwd)/reports/report-$STAMP.html"
