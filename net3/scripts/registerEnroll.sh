#!/usr/bin/env bash
set -e

N=$1; CAPORT=$2
[ -n "$N" ] && [ -n "$CAPORT" ] || { echo "usage: $0 <org number> <CA port>"; exit 1; }

ORG=org$N; DOMAIN=$ORG.sugar.com; CANAME=ca-$ORG
BASE=$PWD/organizations/peerOrganizations/$DOMAIN
CAFILE=$PWD/organizations/fabric-ca/$ORG/ca-cert.pem
[ -f "$CAFILE" ] || { echo "missing $CAFILE: are you in ~/fabric-log/net3 and are the CAs up?"; exit 1; }

export FABRIC_CA_CLIENT_HOME=$BASE
rm -rf "$BASE"
mkdir -p "$BASE"

echo "== $ORG: enrolling the CA admin"
fabric-ca-client enroll -u https://admin:adminpw@localhost:$CAPORT --caname $CANAME --tls.certfiles "$CAFILE"

cat > "$BASE/msp/config.yaml" <<EOF
NodeOUs:
  Enable: true
  ClientOUIdentifier:
    Certificate: cacerts/localhost-$CAPORT-$CANAME.pem
    OrganizationalUnitIdentifier: client
  PeerOUIdentifier:
    Certificate: cacerts/localhost-$CAPORT-$CANAME.pem
    OrganizationalUnitIdentifier: peer
  AdminOUIdentifier:
    Certificate: cacerts/localhost-$CAPORT-$CANAME.pem
    OrganizationalUnitIdentifier: admin
  OrdererOUIdentifier:
    Certificate: cacerts/localhost-$CAPORT-$CANAME.pem
    OrganizationalUnitIdentifier: orderer
EOF

mkdir -p "$BASE/msp/tlscacerts" "$BASE/tlsca" "$BASE/ca"
cp "$CAFILE" "$BASE/msp/tlscacerts/ca.crt"
cp "$CAFILE" "$BASE/tlsca/tlsca.$DOMAIN-cert.pem"
cp "$CAFILE" "$BASE/ca/ca.$DOMAIN-cert.pem"

enroll_node() {
  local ID=$1 SECRET=$2 TYPE=$3 DIR=$4 HOST=$5
  echo "== $ORG: $ID ($TYPE)"
  fabric-ca-client register --caname $CANAME --id.name "$ID" --id.secret "$SECRET" --id.type "$TYPE" \
    --tls.certfiles "$CAFILE" || echo "   (register failed; fine if $ID was registered by an earlier run)"
  fabric-ca-client enroll -u https://$ID:$SECRET@localhost:$CAPORT --caname $CANAME -M "$DIR/msp" --tls.certfiles "$CAFILE"
  cp "$BASE/msp/config.yaml" "$DIR/msp/config.yaml"
  if [ -n "$HOST" ]; then
    fabric-ca-client enroll -u https://$ID:$SECRET@localhost:$CAPORT --caname $CANAME -M "$DIR/tls" \
      --enrollment.profile tls --csr.hosts "$HOST" --csr.hosts localhost --tls.certfiles "$CAFILE"
    cp "$DIR"/tls/tlscacerts/* "$DIR/tls/ca.crt"
    cp "$DIR"/tls/signcerts/*  "$DIR/tls/server.crt"
    cp "$DIR"/tls/keystore/*   "$DIR/tls/server.key"
    mkdir -p "$DIR/msp/tlscacerts" && cp "$DIR"/tls/tlscacerts/* "$DIR/msp/tlscacerts/"
  fi
}

enroll_node peer0         peer0pw         peer    "$BASE/peers/peer0.$DOMAIN"         peer0.$DOMAIN
enroll_node orderer$N     orderer${N}pw   orderer "$BASE/orderers/orderer$N.$DOMAIN"  orderer$N.$DOMAIN
enroll_node user1         user1pw         client  "$BASE/users/User1@$DOMAIN"         ""
enroll_node org${N}admin  org${N}adminpw  admin   "$BASE/users/Admin@$DOMAIN"         ""

echo "== $ORG done"
