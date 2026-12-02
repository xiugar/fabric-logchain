#!/usr/bin/env bash
# Prints clean, screenshot-ready proof that the environment is set up.
# usage: ./scripts/proof.sh 1|2|3|4|5|6|all

cd "$(dirname "$0")/.." || exit 1
export PATH=$HOME/fabric-log/fabric-samples/bin:$PATH
source scripts/setOrg.sh >/dev/null

B=$'\e[1;36m'; G=$'\e[1;32m'; N=$'\e[0m'
title() { clear 2>/dev/null; echo "${B}== $1 ==${N}"; echo "   $(date '+%Y-%m-%d %H:%M')  $(whoami)@$(hostname -s)"; echo; }

p1() {
  title "1. Хөгжүүлэлтийн орчин (tools)"
  echo "${G}OS:${N}        $(sw_vers -productName) $(sw_vers -productVersion), $(uname -m), $(sysctl -n machdep.cpu.brand_string)"
  echo "${G}Colima:${N}"; colima list | sed 's/^/           /'
  echo "${G}Docker:${N}    $(docker --version)"
  echo "${G}Compose:${N}   $(docker compose version)"
  echo "${G}Go:${N}        $(go version)"
  echo "${G}jq:${N}        $(jq --version)"
  echo "${G}Fabric:${N}    peer $(peer version | awk '/Version/{print $2; exit}')," \
       "configtxgen $(configtxgen -version | awk '/Version/{print $2}')," \
       "fabric-ca-client $(fabric-ca-client version | awk '/Version/{print $2}')"
}

p2() {
  title "2. Ажиллаж буй сүлжээ (12 контейнер)"
  docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}' | grep -E 'NAMES|org|couch' | sort -k1,1
  echo; echo "${G}Нийт:${N} $(docker ps --format '{{.Names}}' | grep -cE 'org|couch') контейнер"
}

p3() {
  title "3. Fabric CA-аас олгосон сертификатууд"
  for n in 1 2 3; do
    D=$NET/org$n.sugar.com
    for f in users/Admin@org$n.sugar.com users/User1@org$n.sugar.com \
             peers/peer0.org$n.sugar.com orderers/orderer$n.org$n.sugar.com; do
      s=$(openssl x509 -in $D/$f/msp/signcerts/cert.pem -noout -subject | grep -oE 'OU=[a-z]+.*')
      printf "  Org%s  %-32s %s\n" $n "${f#*/}" "$s"
    done
  done
}

p4() {
  title "4. Raft orderer-ууд logchannel-д нэгдсэн"
  for n in 1 2 3; do
    O=$NET/org$n.sugar.com/orderers/orderer$n.org$n.sugar.com/tls
    r=$(osnadmin channel list --channelID logchannel -o localhost:$((6053+n*1000)) \
         --ca-file $O/ca.crt --client-cert $O/server.crt --client-key $O/server.key | sed 1d)
    printf "  orderer%s.org%s  %-10s %-7s height=%s\n" $n $n \
      "$(jq -r .consensusRelation <<<"$r")" "$(jq -r .status <<<"$r")" "$(jq -r .height <<<"$r")"
  done
  echo; echo "${G}Raft лидер:${N}"
  docker logs orderer1.org1.sugar.com 2>&1 | grep -oE 'Raft leader changed: [0-9]+ -> [0-9]+' | tail -1 | sed 's/^/  /'
}

p5() {
  title "5. 3 байгууллагын леджер синхрон (ижил хэш)"
  for n in 1 2 3; do
    setOrg $n >/dev/null
    i=$(peer channel getinfo -c logchannel 2>/dev/null | sed 's/^Blockchain info: //')
    printf "  Org%s peer0  height=%s  hash=%s\n" $n "$(jq -r .height <<<"$i")" "$(jq -r .currentBlockHash <<<"$i")"
  done
}

p6() {
  title "6. Чейнкод суулгаж баталгаажуулсан"
  setOrg 1 >/dev/null
  peer lifecycle chaincode querycommitted -C logchannel 2>&1 | sed 's/^/  /'
}

case "$1" in
  1|2|3|4|5|6) p$1 ;;
  all) for i in 1 2 3 4 5 6; do p$i; echo; done ;;
  *) echo "usage: $0 1|2|3|4|5|6|all"; exit 1 ;;
esac
