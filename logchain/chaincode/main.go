package main

import (
	"log"

	"github.com/hyperledger/fabric-contract-api-go/v2/contractapi"
)

func main() {
	cc, err := contractapi.NewChaincode(&LogContract{})
	if err != nil {
		log.Panicf("create logchain chaincode: %v", err)
	}
	if err := cc.Start(); err != nil {
		log.Panicf("start logchain chaincode: %v", err)
	}
}
