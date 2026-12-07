// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {HashwardVault, HashwardVaultFactory} from "../src/HashwardVault.sol";
import {Lamport} from "./Lamport.sol";

contract Token {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 v) external { balanceOf[to] += v; }
    function transfer(address to, uint256 v) external returns (bool) { balanceOf[msg.sender] -= v; balanceOf[to] += v; return true; }
}

contract Reverter {
    receive() external payable { revert("no"); }
}

contract HashwardVaultTest is Test {
    bytes32 constant SEED = keccak256("test vault seed");
    uint256 constant CAP = 0.1 ether;
    HashwardVaultFactory factory;
    HashwardVault vault;
    address alice = makeAddr("alice");
    address relayer = makeAddr("relayer");

    function setUp() public {
        factory = new HashwardVaultFactory(CAP);
        bytes32 pkh0 = Lamport.pkh(SEED, 0);
        vault = factory.create(pkh0);
        vm.deal(address(this), 10 ether);
        (bool ok,) = address(vault).call{value: 0.05 ether}("");
        assertTrue(ok);
    }

    function _send(uint32 n, address to, uint256 value, bytes memory data) internal returns (bool success) {
        bytes32 next = Lamport.pkh(SEED, n + 1);
        bytes32 m = vault.digest(to, value, data, next);
        bytes32[2][256] memory sig = Lamport.sign(SEED, n, m);
        vm.prank(relayer); // anyone may relay: the relayer's key is irrelevant to authorisation
        (success,) = vault.execute(to, value, data, next, sig);
    }

    function test_factoryAddressIsPredictable() public view {
        assertEq(factory.vaultAddress(Lamport.pkh(SEED, 0)), address(vault));
        assertEq(vault.cap(), CAP);
    }

    function test_withdrawRotatesKey() public {
        assertTrue(_send(0, alice, 0.01 ether, ""));
        assertEq(alice.balance, 0.01 ether);
        assertEq(vault.nonce(), 1);
        assertEq(vault.pkh(), Lamport.pkh(SEED, 1));
        assertTrue(_send(1, alice, 0.02 ether, ""));
        assertEq(alice.balance, 0.03 ether);
        assertEq(vault.pkh(), Lamport.pkh(SEED, 2));
    }

    function test_replayFails() public {
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, vault.digest(alice, 0.01 ether, "", next));
        vault.execute(alice, 0.01 ether, "", next, sig);
        vm.expectRevert(HashwardVault.BadNextKey.selector); // next == current pkh now
        vault.execute(alice, 0.01 ether, "", next, sig);
    }

    function test_frontRunnerCannotChangeAnything() public {
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, vault.digest(alice, 0.01 ether, "", next));
        address mallory = makeAddr("mallory");
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(mallory, 0.01 ether, "", next, sig);
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(alice, 0.05 ether, "", next, sig);
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(alice, 0.01 ether, "", keccak256("attacker key"), sig);
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(alice, 0.01 ether, hex"01", next, sig);
    }

    function testFuzz_forgedSignatureFails(uint8 pos, uint8 half, bytes32 junk) public {
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, vault.digest(alice, 0.01 ether, "", next));
        vm.assume(junk != sig[pos][half % 2]);
        sig[pos][half % 2] = junk;
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(alice, 0.01 ether, "", next, sig);
    }

    function testFuzz_anyRecipientAnyAmount(address to, uint256 value) public {
        vm.assume(to.code.length == 0 && uint160(to) > 0x1000 && to != address(vault));
        value = bound(value, 0, address(vault).balance);
        uint256 before = to.balance;
        assertTrue(_send(0, to, value, ""));
        assertEq(to.balance, before + value);
    }

    function test_wrongKeyIndexFails() public {
        bytes32 next = Lamport.pkh(SEED, 2);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 1, vault.digest(alice, 1, "", next)); // key 1 before key 0 is used
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(alice, 1, "", next, sig);
    }

    function test_otherChainDigestFails() public {
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32 m = vault.digest(alice, 1, "", next);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, m);
        vm.chainId(1);
        vm.expectRevert(HashwardVault.BadSignature.selector);
        vault.execute(alice, 1, "", next, sig);
    }

    function test_failedCallStillSpendsTheKey() public {
        Reverter r = new Reverter();
        assertFalse(_send(0, address(r), 0.01 ether, ""));
        assertEq(vault.nonce(), 1); // the revealed key can never be used again
        assertEq(address(vault).balance, 0.05 ether);
        assertTrue(_send(1, alice, 0.01 ether, ""));
    }

    function test_capIsEnforced() public {
        (bool ok,) = address(vault).call{value: 0.05 ether}("");
        assertTrue(ok); // exactly at the cap
        (ok,) = address(vault).call{value: 1}("");
        assertFalse(ok);
        vm.expectRevert();
        factory.create{value: CAP + 1}(Lamport.pkh(keccak256("other"), 0));
    }

    function test_tokensMoveToo() public {
        Token t = new Token();
        t.mint(address(vault), 500);
        assertTrue(_send(0, address(t), 0, abi.encodeCall(Token.transfer, (alice, 200))));
        assertEq(t.balanceOf(alice), 200);
    }

    function test_zeroAndSameNextKeyRejected() public {
        bytes32[2][256] memory sig;
        vm.expectRevert(HashwardVault.BadNextKey.selector);
        vault.execute(alice, 0, "", bytes32(0), sig);
        bytes32 cur = vault.pkh();
        vm.expectRevert(HashwardVault.BadNextKey.selector);
        vault.execute(alice, 0, "", cur, sig);
    }

    /// The browser's TypeScript signer must produce what this contract accepts: a vector written by the
    /// app's own code (vault.test.ts) is checked here.
    function test_browserVector() public {
        string memory json = vm.readFile("test/vectors/browser.json");
        bytes32 seed = vm.parseJsonBytes32(json, ".seed");
        bytes32 pkh0 = vm.parseJsonBytes32(json, ".pkh0");
        bytes32 pkh1 = vm.parseJsonBytes32(json, ".pkh1");
        assertEq(Lamport.pkh(seed, 0), pkh0, "pkh0");
        assertEq(Lamport.pkh(seed, 1), pkh1, "pkh1");
        bytes32 m = vm.parseJsonBytes32(json, ".message");
        bytes32[] memory flat = vm.parseJsonBytes32Array(json, ".sig");
        bytes32[2][256] memory sig;
        for (uint256 i; i < 256; ++i) (sig[i][0], sig[i][1]) = (flat[2 * i], flat[2 * i + 1]);
        assertTrue(vault.verify(m, sig, pkh0));
    }
}
