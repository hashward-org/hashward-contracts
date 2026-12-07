// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {HashwardAgentAccountFactory} from "../src/HashwardAgentAccount.sol";

/// forge script script/DeployAgent.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com --broadcast
contract DeployAgent is Script {
    function run() external {
        uint256 cap = vm.envOr("VAULT_CAP_WEI", uint256(0.1 ether));
        vm.startBroadcast(vm.envUint("DEPLOYER_KEY"));
        HashwardAgentAccountFactory f = new HashwardAgentAccountFactory(cap);
        vm.stopBroadcast();
        console.log("agent account factory", address(f));
        console.log("cap", cap);
    }
}
