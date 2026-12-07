// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {HashwardControllerFactory} from "../src/HashwardController.sol";

/// forge script script/DeployController.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com --broadcast
contract DeployController is Script {
    function run() external {
        vm.startBroadcast(vm.envUint("DEPLOYER_KEY"));
        HashwardControllerFactory f = new HashwardControllerFactory();
        vm.stopBroadcast();
        console.log("controller factory", address(f));
    }
}
