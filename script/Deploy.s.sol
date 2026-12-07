// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {HashwardVaultFactory} from "../src/HashwardVault.sol";

/// forge script script/Deploy.s.sol --rpc-url https://rpc.mainnet.chain.robinhood.com --broadcast
contract Deploy is Script {
    function run() external {
        uint256 cap = vm.envOr("VAULT_CAP_WEI", uint256(0.1 ether));
        vm.startBroadcast(vm.envUint("DEPLOYER_KEY"));
        HashwardVaultFactory f = new HashwardVaultFactory(cap);
        vm.stopBroadcast();
        console.log("factory", address(f));
        console.log("cap", cap);
    }
}
