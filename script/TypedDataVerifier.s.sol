// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {TypedDataVerifier} from "../src/TypedDataVerifier.sol";

/**
 * @title TypedDataVerifierScript
 * @notice Deployment script for TypedDataVerifier.
 *
 * Local Anvil:
 *   export PRIVATE_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
 *   forge script script/TypedDataVerifier.s.sol:TypedDataVerifierScript --rpc-url http://127.0.0.1:8545 --broadcast
 *
 * Sepolia:
 *   source .env
 *   forge script script/TypedDataVerifier.s.sol:TypedDataVerifierScript --rpc-url $SEPOLIA_RPC_URL --broadcast --verify
 */
contract TypedDataVerifierScript is Script {
    function setUp() public {}

    function run() public {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");

        vm.startBroadcast(deployerPrivateKey);

        TypedDataVerifier verifier = new TypedDataVerifier();

        console2.log("TypedDataVerifier deployed at:", address(verifier));
        console2.log("Name:", verifier.NAME());
        console2.log("Version:", verifier.VERSION());
        console2.log("Domain Separator:", vm.toString(verifier.DOMAIN_SEPARATOR()));

        vm.stopBroadcast();
    }
}
