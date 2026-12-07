// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {HashwardVaultV2, HashwardVaultV2Factory} from "../src/HashwardVaultV2.sol";
import {DrillToken} from "../src/DrillToken.sol";
import {Lamport} from "./Lamport.sol";

contract FalseToken {
    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}

contract Sink {
    uint256 public hits;
    function hit() external payable {
        hits += 1;
    }
    function boom() external pure {
        revert("boom");
    }
}

contract HashwardVaultV2Test is Test {
    bytes32 constant SEED = keccak256("vault words");
    bytes32 constant NEW_SEED = keccak256("new words");
    uint256 constant CAP = 1 ether;
    uint256 constant DELAY = 1 days;
    uint256 constant RDELAY = 3 days;
    uint256 constant ETH_DAY = 0.1 ether;

    uint8 constant CALL = 1;
    uint8 constant CANCEL = 2;
    uint8 constant CANCEL_ALL = 3;
    uint8 constant CANCEL_RECOVERY = 4;
    uint8 constant SIGN_MESSAGE = 5;
    uint8 constant G_CANCEL = 1;
    uint8 constant G_LOCK = 2;
    uint8 constant G_RECOVER = 3;
    uint8 constant NONE = 0;
    uint8 constant RAN = 1;
    uint8 constant QUEUED = 2;
    uint8 constant FAILED = 3;
    uint8 constant DONE = 4;

    HashwardVaultV2Factory factory;
    HashwardVaultV2 v;
    DrillToken token;
    Sink sink;
    address alice = makeAddr("alice");
    address g1 = makeAddr("g1");
    address g2 = makeAddr("g2");
    address g3 = makeAddr("g3");
    uint32 n; // next key index of SEED

    function _cfg() internal view returns (HashwardVaultV2.Config memory c) {
        address[] memory gs = new address[](3);
        (gs[0], gs[1], gs[2]) = (g1, g2, g3);
        c = HashwardVaultV2.Config({delay: DELAY, recoveryDelay: RDELAY, guardians: gs, threshold: 2, ethPerDay: ETH_DAY});
    }

    function setUp() public {
        factory = new HashwardVaultV2Factory(CAP);
        v = factory.create{value: 0.5 ether}(Lamport.pkh(SEED, 0), _cfg());
        token = new DrillToken(address(v), 1000 ether);
        sink = new Sink();
    }

    function _act(bytes32 seed, uint32 k, uint8 action, bytes memory data, bytes32 arg) internal returns (uint8) {
        bytes32 next = Lamport.pkh(seed, k + 1);
        bytes32[2][256] memory sig = Lamport.sign(seed, k, v.digest(action, data, arg, next));
        return v.act(action, data, arg, next, sig);
    }

    function _act(uint8 action, bytes memory data, bytes32 arg) internal returns (uint8 r) {
        r = _act(SEED, n, action, data, arg);
        n += 1;
    }

    function _one(address to, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        HashwardVaultV2.Call[] memory cs = new HashwardVaultV2.Call[](1);
        cs[0] = HashwardVaultV2.Call(to, value, data);
        return abi.encode(cs);
    }

    function _xfer(address to, uint256 amt) internal view returns (bytes memory) {
        return _one(address(token), 0, abi.encodeCall(DrillToken.transfer, (to, amt)));
    }

    function _setLimit(address asset, uint256 perDay) internal {
        bytes memory d = _one(address(v), 0, abi.encodeCall(HashwardVaultV2.setLimit, (asset, perDay)));
        assertEq(_act(CALL, d, "limit"), QUEUED);
        vm.warp(block.timestamp + DELAY);
        v.execute(d, "limit");
    }

    // ------------------------------------------------------------ creation

    function test_addressIsPredictable() public view {
        assertEq(factory.vaultAddress(Lamport.pkh(SEED, 0), _cfg()), address(v));
        assertEq(v.guardians().length, 3);
        assertEq(v.threshold(), 2);
        assertEq(v.available(address(0)), ETH_DAY);
    }

    function test_badConfigRejected() public {
        HashwardVaultV2.Config memory c = _cfg();
        c.threshold = 4;
        vm.expectRevert(HashwardVaultV2.BadGuardians.selector);
        factory.create(Lamport.pkh(NEW_SEED, 0), c);
        c = _cfg();
        c.delay = 10 minutes;
        vm.expectRevert(HashwardVaultV2.BadDelay.selector);
        factory.create(Lamport.pkh(NEW_SEED, 0), c);
    }

    function test_capHolds() public {
        vm.deal(alice, 1 ether);
        vm.prank(alice);
        (bool ok,) = address(v).call{value: 0.6 ether}("");
        assertFalse(ok);
    }

    // ------------------------------------------------------------ limits

    function test_smallSendRunsNow() public {
        assertEq(_act(CALL, _one(alice, 0.04 ether, ""), "a"), RAN);
        assertEq(alice.balance, 0.04 ether);
        assertEq(v.available(address(0)), 0.06 ether);
        assertEq(v.nonce(), 1);
    }

    function test_overLimitWaits() public {
        bytes memory d = _one(alice, 0.3 ether, "");
        assertEq(_act(CALL, d, "a"), QUEUED);
        assertEq(alice.balance, 0);
        assertEq(v.available(address(0)), ETH_DAY); // nothing drawn

        vm.expectRevert(HashwardVaultV2.NotReady.selector);
        v.execute(d, "a");
        vm.warp(block.timestamp + DELAY);
        vm.prank(alice);
        v.execute(d, "a");
        assertEq(alice.balance, 0.3 ether);
        vm.expectRevert(HashwardVaultV2.NotQueued.selector);
        v.execute(d, "a");
    }

    function test_limitResetsAfterADay() public {
        assertEq(_act(CALL, _one(alice, 0.1 ether, ""), "a"), RAN);
        assertEq(_act(CALL, _one(alice, 0.01 ether, ""), "b"), QUEUED);
        vm.warp(block.timestamp + 1 days);
        assertEq(_act(CALL, _one(alice, 0.05 ether, ""), "c"), RAN);
    }

    function test_tokenWithoutLimitWaits() public {
        assertEq(_act(CALL, _xfer(alice, 1 ether), "t"), QUEUED);
    }

    function test_tokenLimit() public {
        _setLimit(address(token), 10 ether);
        assertEq(_act(CALL, _xfer(alice, 6 ether), "t1"), RAN);
        assertEq(token.balanceOf(alice), 6 ether);
        assertEq(_act(CALL, _xfer(alice, 6 ether), "t2"), QUEUED);
    }

    function test_approvalAlwaysWaits() public {
        _setLimit(address(token), 10 ether);
        assertEq(_act(CALL, _one(address(token), 0, abi.encodeCall(DrillToken.approve, (alice, 1))), "ap"), QUEUED);
    }

    function test_contractCallWithEthWaits() public {
        assertEq(_act(CALL, _one(address(sink), 0.01 ether, abi.encodeCall(Sink.hit, ())), "s"), QUEUED);
    }

    function test_settingsCannotRunNow() public {
        bytes memory d = _one(address(v), 0, abi.encodeCall(HashwardVaultV2.setLimit, (address(0), 100 ether)));
        assertEq(_act(CALL, d, "x"), QUEUED);
        vm.expectRevert(HashwardVaultV2.OnlySelf.selector);
        v.setLimit(address(0), 100 ether);
        vm.expectRevert(HashwardVaultV2.OnlySelf.selector);
        v.runNow(_one(alice, 1, ""));
    }

    function test_falseReturningTokenIsAFailure() public {
        FalseToken f = new FalseToken();
        _setLimit(address(f), 10);
        assertEq(_act(CALL, _one(address(f), 0, abi.encodeCall(FalseToken.transfer, (alice, 1))), "f"), FAILED);
        assertEq(v.available(address(f)), 10); // allowance restored
        assertEq(v.nonce(), 2); // key still spent
    }

    // ------------------------------------------------------------ batches

    function test_batchRunsTogether() public {
        _setLimit(address(token), 10 ether);
        HashwardVaultV2.Call[] memory cs = new HashwardVaultV2.Call[](3);
        cs[0] = HashwardVaultV2.Call(alice, 0.02 ether, "");
        cs[1] = HashwardVaultV2.Call(address(token), 0, abi.encodeCall(DrillToken.transfer, (alice, 2 ether)));
        cs[2] = HashwardVaultV2.Call(g1, 0.03 ether, "");
        assertEq(_act(CALL, abi.encode(cs), "b"), RAN);
        assertEq(alice.balance, 0.02 ether);
        assertEq(g1.balance, 0.03 ether);
        assertEq(token.balanceOf(alice), 2 ether);
        assertEq(v.available(address(0)), 0.05 ether);
    }

    function test_batchOverLimitWaitsWhole() public {
        HashwardVaultV2.Call[] memory cs = new HashwardVaultV2.Call[](2);
        cs[0] = HashwardVaultV2.Call(alice, 0.06 ether, "");
        cs[1] = HashwardVaultV2.Call(g1, 0.06 ether, "");
        assertEq(_act(CALL, abi.encode(cs), "b"), QUEUED);
        assertEq(alice.balance, 0);
        assertEq(v.available(address(0)), ETH_DAY);
    }

    function test_failingQueuedBatchIsAtomic() public {
        HashwardVaultV2.Call[] memory cs = new HashwardVaultV2.Call[](2);
        cs[0] = HashwardVaultV2.Call(address(sink), 0, abi.encodeCall(Sink.hit, ()));
        cs[1] = HashwardVaultV2.Call(address(sink), 0, abi.encodeCall(Sink.boom, ()));
        bytes memory d = abi.encode(cs);
        assertEq(_act(CALL, d, "b"), QUEUED);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert();
        v.execute(d, "b");
        assertEq(sink.hits(), 0);
        assertGt(v.etaOf(v.opId(d, "b")), 0); // still queued
    }

    function test_starvedRelayDoesNotSpendKey() public {
        bytes memory d = _one(alice, 0.01 ether, "");
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, v.digest(CALL, d, "g", next));
        bytes memory relayed = abi.encodeCall(HashwardVaultV2.act, (CALL, d, "g", next, sig));
        // whatever gas a relayer gives it, the key is either untouched or spent on a send that happened
        bool reverted;
        bool landed;
        for (uint256 gas = 100_000; gas < 1_500_000; gas += 2_000) {
            uint256 snap = vm.snapshotState();
            (bool ok,) = address(v).call{gas: gas}(relayed);
            if (ok) {
                landed = true;
                assertEq(v.nonce(), 1);
                assertEq(alice.balance, 0.01 ether, "key spent without the send");
            } else {
                reverted = true;
                assertEq(v.nonce(), 0, "key spent by a reverted relay");
            }
            vm.revertToState(snap);
        }
        assertTrue(reverted && landed);
    }

    // ------------------------------------------------------------ cancelling

    function test_ownerCancels() public {
        bytes memory d = _one(alice, 0.5 ether, "");
        _act(CALL, d, "a");
        assertEq(_act(CANCEL, "", v.opId(d, "a")), DONE);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(HashwardVaultV2.NotQueued.selector);
        v.execute(d, "a");
    }

    function test_cancelAllVoidsQueue() public {
        bytes memory d = _one(alice, 0.5 ether, "");
        _act(CALL, d, "a");
        assertEq(_act(CANCEL_ALL, "", 0), DONE);
        assertEq(v.etaOf(v.opId(d, "a")), 0);
    }

    function test_unknownActionStillSpendsKey() public {
        assertEq(_act(9, "", 0), NONE);
        assertEq(v.nonce(), 1);
    }

    function test_keyCannotBeReplayed() public {
        bytes memory d = _one(alice, 0.01 ether, "");
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, v.digest(CALL, d, "a", next));
        v.act(CALL, d, "a", next, sig);
        vm.expectRevert(HashwardVaultV2.BadNextKey.selector); // the same next key is now the live one
        v.act(CALL, d, "a", next, sig);
        vm.expectRevert(HashwardVaultV2.BadSignature.selector); // and the old signature fits no other message
        v.act(CALL, d, "a", Lamport.pkh(SEED, 2), sig);
    }

    // ------------------------------------------------------------ guardians

    function test_guardiansCancelAThiefsCall() public {
        bytes memory d = _one(alice, 0.4 ether, ""); // a thief with the words queues a drain
        _act(CALL, d, "steal");
        bytes32 id = v.opId(d, "steal");
        vm.prank(g1);
        assertFalse(v.propose(G_CANCEL, id));
        assertGt(v.etaOf(id), 0); // one guardian is not enough
        vm.prank(g2);
        assertTrue(v.propose(G_CANCEL, id));
        assertEq(v.etaOf(id), 0);
    }

    function test_guardianLockStopsInstantSpending() public {
        vm.prank(g1);
        v.propose(G_LOCK, 0);
        vm.prank(g3);
        v.propose(G_LOCK, 0);
        assertEq(v.available(address(0)), 0);
        assertEq(_act(CALL, _one(alice, 0.01 ether, ""), "a"), QUEUED);
        assertEq(_act(SIGN_MESSAGE, "hello", 0), NONE);
        vm.warp(block.timestamp + v.LOCK_TIME());
        assertEq(_act(CALL, _one(alice, 0.01 ether, ""), "b"), RAN);
    }

    function test_strangerCannotPropose() public {
        vm.prank(alice);
        vm.expectRevert(HashwardVaultV2.NotGuardian.selector);
        v.propose(G_LOCK, 0);
        vm.prank(g1);
        v.propose(G_LOCK, 0);
        vm.prank(g1);
        vm.expectRevert(HashwardVaultV2.AlreadySupported.selector);
        v.propose(G_LOCK, 0);
    }

    function test_recoveryToNewWords() public {
        bytes memory d = _one(alice, 0.5 ether, "");
        _act(CALL, d, "q");
        bytes32 newPkh = Lamport.pkh(NEW_SEED, 0);
        vm.prank(g1);
        v.propose(G_RECOVER, newPkh);
        vm.prank(g2);
        v.propose(G_RECOVER, newPkh);
        vm.expectRevert(HashwardVaultV2.NotReady.selector);
        v.finishRecovery();
        vm.warp(block.timestamp + RDELAY);
        v.finishRecovery();
        assertEq(v.pkh(), newPkh);
        assertEq(v.etaOf(v.opId(d, "q")), 0); // queue voided
        assertEq(_act(NEW_SEED, 0, CALL, _one(alice, 0.01 ether, ""), "n"), RAN);
    }

    function test_ownerVetoesRecovery() public {
        bytes32 newPkh = Lamport.pkh(NEW_SEED, 0);
        vm.prank(g1);
        v.propose(G_RECOVER, newPkh);
        vm.prank(g2);
        v.propose(G_RECOVER, newPkh);
        assertEq(_act(CANCEL_RECOVERY, "", 0), DONE);
        vm.warp(block.timestamp + RDELAY);
        vm.expectRevert(HashwardVaultV2.NotQueued.selector);
        v.finishRecovery();
    }

    function test_guardianChangeVoidsSupport() public {
        vm.prank(g1);
        v.propose(G_LOCK, 0);
        address[] memory gs = new address[](2);
        (gs[0], gs[1]) = (g2, g3);
        bytes memory d = _one(address(v), 0, abi.encodeCall(HashwardVaultV2.setGuardians, (gs, 2)));
        _act(CALL, d, "g");
        vm.warp(block.timestamp + DELAY);
        v.execute(d, "g");
        assertFalse(v.isGuardian(g1));
        vm.prank(g2);
        assertFalse(v.propose(G_LOCK, 0)); // g1's earlier support no longer counts
    }

    // ------------------------------------------------------------ sign-in

    function test_signInMessage() public {
        bytes memory msg_ = "www.hashward.org wants you to sign in with your Ethereum account";
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n", "64", msg_));
        assertEq(v.personalHash(msg_), h);
        assertEq(v.isValidSignature(h, ""), bytes4(0xffffffff));
        assertEq(_act(SIGN_MESSAGE, msg_, 0), DONE);
        assertEq(v.isValidSignature(h, ""), bytes4(0x1626ba7e));
    }

    function test_typedDataHashOnlyThroughQueue() public {
        bytes32 h = keccak256("an EIP-712 order");
        bytes memory d = _one(address(v), 0, abi.encodeCall(HashwardVaultV2.approveHash, (h, true)));
        assertEq(_act(CALL, d, "h"), QUEUED);
        assertEq(v.isValidSignature(h, ""), bytes4(0xffffffff));
        vm.warp(block.timestamp + DELAY);
        v.execute(d, "h");
        assertEq(v.isValidSignature(h, ""), bytes4(0x1626ba7e));
    }

    function testFuzz_personalHashMatchesLength(bytes calldata m) public view {
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n", vm.toString(m.length), m));
        assertEq(v.personalHash(m), h);
    }

    // ------------------------------------------------------------ gas

    function test_gas_instantSend() public {
        bytes memory d = _one(alice, 0.01 ether, "");
        bytes32 next = Lamport.pkh(SEED, 1);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, v.digest(CALL, d, "a", next));
        uint256 g = gasleft();
        v.act(CALL, d, "a", next, sig);
        emit log_named_uint("instant send gas (execution only)", g - gasleft());
    }
}
