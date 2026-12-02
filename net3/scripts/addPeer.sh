#!/usr/bin/env bash
# Add one more peer identity to an existing org WITHOUT touching anything that exists.
# (registerEnroll.sh rebuilds the whole org from scratch; never use it on a live network.)
#   usage: scripts/addPeer.sh <org number> <CA port> <peer name>     e.g. scripts/addPeer.sh 1 7054 peer1
set -e

N=$1; CAPORT=$2; NAME=$3
[ -n "$N" ] && [ -n "$CAPORT" ] && [ -n "$NAME" ] || { echo "usage: $0 <org number> <CA port> <peer name>"; exit 1; }

ORG=org$N; DOMAIN=$ORG.sugar.com; CANAME=ca-$ORG
BASE=$PWD/organizations/peerOrganizations/$DOMAIN
CAFILE=$PWD/organizations/fabric-ca/$ORG/ca-cert.pem
HOST=$NAME.$DOMAIN; DIR=$BASE/peers/$HOST
[ -f "$CAFILE" ] || { echo "missing $CAFILE: are you in ~/fabric-log/net3 and are the CAs up?"; exit 1; }
[ -d "$DIR" ] && { echo "$DIR already exists - not overwriting"; exit 1; }

# The CA admin's enrollment (made by registerEnroll.sh) lives in $BASE; it is allowed to register new identities.
export FABRIC_CA_CLIENT_HOME=$BASE

echo "== 1. register $NAME with $CANAME (the CA now knows this identity and its secret)"
fabric-ca-client register --caname $CANAME --id.name "$NAME" --id.secret "${NAME}pw" --id.type peer --tls.certfiles "$CAFILE"

echo "== 2. enroll the identity certificate (role = peer, used to sign endorsements)"
fabric-ca-client enroll -u https://$NAME:${NAME}pw@localhost:$CAPORT --caname $CANAME -M "$DIR/msp" --tls.certfiles "$CAFILE"
cp "$BASE/msp/config.yaml" "$DIR/msp/config.yaml"

echo "== 3. enroll the TLS certificate (valid for $HOST and localhost)"
fabric-ca-client enroll -u https://$NAME:${NAME}pw@localhost:$CAPORT --caname $CANAME -M "$DIR/tls" \
  --enrollment.profile tls --csr.hosts "$HOST" --csr.hosts localhost --tls.certfiles "$CAFILE"
cp "$DIR"/tls/tlscacerts/* "$DIR/tls/ca.crt"
cp "$DIR"/tls/signcerts/*  "$DIR/tls/server.crt"
cp "$DIR"/tls/keystore/*   "$DIR/tls/server.key"
mkdir -p "$DIR/msp/tlscacerts" && cp "$DIR"/tls/tlscacerts/* "$DIR/msp/tlscacerts/"

echo "== $HOST ready:"
openssl x509 -in "$DIR/msp/signcerts/cert.pem" -noout -subject
