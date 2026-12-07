// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {HashwardVaultV2Factory} from "../src/HashwardVaultV2.sol";

/// forge script script/DeployVaultV2.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com --broadcast
contract DeployVaultV2 is Script {
    function run() external {
        uint256 cap = vm.envOr("VAULT_CAP_WEI", uint256(0.1 ether));
        vm.startBroadcast(vm.envUint("DEPLOYER_KEY"));
        HashwardVaultV2Factory f = new HashwardVaultV2Factory(cap);
        vm.stopBroadcast();
        console.log("vault v2 factory", address(f));
        console.log("cap", cap);
    }
}
