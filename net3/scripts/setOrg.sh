export FABRIC_CFG_PATH=$HOME/fabric-log/fabric-samples/config
export CORE_PEER_TLS_ENABLED=true
export NET=$HOME/fabric-log/net3/organizations/peerOrganizations

setOrg() {
  local N=$1
  case $N in
    1) local PEER_PORT=7051 ;;
    2) local PEER_PORT=9051 ;;
    3) local PEER_PORT=11051 ;;
    *) echo "usage: setOrg 1|2|3"; return 1 ;;
  esac
  export CORE_PEER_LOCALMSPID=Org${N}MSP
  export CORE_PEER_ADDRESS=localhost:$PEER_PORT
  export CORE_PEER_TLS_ROOTCERT_FILE=$NET/org$N.sugar.com/tlsca/tlsca.org$N.sugar.com-cert.pem
  export CORE_PEER_MSPCONFIGPATH=$NET/org$N.sugar.com/users/Admin@org$N.sugar.com/msp
  export ORDERER_ADDR=localhost:$((6050 + N * 1000))
  export ORDERER_HOST=orderer$N.org$N.sugar.com
  export ORDERER_CA=$CORE_PEER_TLS_ROOTCERT_FILE
  echo "now acting as Org${N} admin -> peer $CORE_PEER_ADDRESS, orderer $ORDERER_ADDR"
}
