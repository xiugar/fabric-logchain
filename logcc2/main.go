package main

import (
	"log"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

// main starts the chaincode process. The peer launches this program in its own
// container and talks to it over gRPC (that's the dev-peer0... container).
func main() {
	cc, err := contractapi.NewChaincode(&LogContract{})
	if err != nil {
		log.Panicf("create chaincode: %v", err)
	}
	if err := cc.Start(); err != nil {
		log.Panicf("start chaincode: %v", err)
	}
}
