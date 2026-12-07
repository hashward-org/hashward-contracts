// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {HashwardController, HashwardControllerFactory} from "../src/HashwardController.sol";
import {Lamport} from "./Lamport.sol";

/// A typical Ownable contract handed to the controller.
contract Owned {
    address public owner;
    uint256 public fee;
    constructor(address o) { owner = o; }
    function setFee(uint256 f) external { require(msg.sender == owner, "not owner"); fee = f; }
    function transferOwnership(address o) external { require(msg.sender == owner, "not owner"); owner = o; }
}

contract HashwardControllerTest is Test {
    bytes32 constant MAIN = keccak256("main words");
    bytes32 constant BACKUP = keccak256("backup words");
    bytes32 constant NEW_MAIN = keccak256("new main words");
    uint256 constant DELAY = 2 days;
    uint256 constant RDELAY = 3 days;

    HashwardControllerFactory factory;
    HashwardController c;
    Owned target;
    address relayer = makeAddr("relayer");
    address alice = makeAddr("alice");

    uint8 constant SCHEDULE = 1;
    uint8 constant CANCEL = 2;
    uint8 constant CANCEL_ALL = 3;
    uint8 constant CANCEL_RECOVERY = 4;

    function setUp() public {
        factory = new HashwardControllerFactory();
        c = factory.create(Lamport.pkh(MAIN, 0), Lamport.pkh(BACKUP, 0), DELAY, RDELAY);
        target = new Owned(address(c));
    }

    function _act(uint32 n, uint8 action, address to, uint256 value, bytes memory data, bytes32 arg) internal returns (bool ok) {
        bytes32 next = Lamport.pkh(MAIN, n + 1);
        bytes32[2][256] memory sig = Lamport.sign(MAIN, n, c.digest(action, to, value, data, arg, next));
        vm.prank(relayer);
        ok = c.act(action, to, value, data, arg, next, sig);
    }

    function _setFee(uint256 f) internal pure returns (bytes memory) {
        return abi.encodeCall(Owned.setFee, (f));
    }

    function test_addressIsPredictable() public view {
        assertEq(factory.controllerAddress(Lamport.pkh(MAIN, 0), Lamport.pkh(BACKUP, 0), DELAY, RDELAY), address(c));
        assertEq(c.delay(), DELAY);
    }

    function test_scheduleWaitExecute() public {
        assertTrue(_act(0, SCHEDULE, address(target), 0, _setFee(7), bytes32("s")));
        assertEq(c.nonce(), 1);
        assertEq(c.pkh(), Lamport.pkh(MAIN, 1));
        bytes32 id = c.opId(address(target), 0, _setFee(7), bytes32("s"));
        assertEq(c.etaOf(id), block.timestamp + DELAY);

        vm.expectRevert(HashwardController.NotReady.selector);
        c.execute(address(target), 0, _setFee(7), bytes32("s"));

        vm.warp(block.timestamp + DELAY);
        vm.prank(alice); // anyone can run a matured call
        c.execute(address(target), 0, _setFee(7), bytes32("s"));
        assertEq(target.fee(), 7);

        vm.expectRevert(HashwardController.NotQueued.selector); // runs once
        c.execute(address(target), 0, _setFee(7), bytes32("s"));
    }

    function test_maturedCallExpires() public {
        _act(0, SCHEDULE, address(target), 0, _setFee(1), 0);
        vm.warp(block.timestamp + DELAY + c.GRACE() + 1);
        vm.expectRevert(HashwardController.Expired.selector);
        c.execute(address(target), 0, _setFee(1), 0);
    }

    function test_failedCallStaysQueued() public {
        // schedule a call the controller can't make yet: target2 isn't owned by it
        Owned other = new Owned(alice);
        _act(0, SCHEDULE, address(other), 0, _setFee(5), 0);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert();
        c.execute(address(other), 0, _setFee(5), 0);
        vm.prank(alice);
        other.transferOwnership(address(c));
        c.execute(address(other), 0, _setFee(5), 0);
        assertEq(other.fee(), 5);
    }

    function test_cancel() public {
        _act(0, SCHEDULE, address(target), 0, _setFee(9), 0);
        bytes32 id = c.opId(address(target), 0, _setFee(9), 0);
        assertTrue(_act(1, CANCEL, address(0), 0, "", id));
        assertEq(c.etaOf(id), 0);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(HashwardController.NotQueued.selector);
        c.execute(address(target), 0, _setFee(9), 0);
    }

    function test_cancelAllVoidsEveryQueuedCall() public {
        _act(0, SCHEDULE, address(target), 0, _setFee(1), 0);
        _act(1, SCHEDULE, address(target), 0, _setFee(2), 0);
        _act(2, CANCEL_ALL, address(0), 0, "", 0);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(HashwardController.NotQueued.selector);
        c.execute(address(target), 0, _setFee(1), 0);
        vm.expectRevert(HashwardController.NotQueued.selector);
        c.execute(address(target), 0, _setFee(2), 0);
        // the same call can be scheduled again in the new epoch
        assertTrue(_act(3, SCHEDULE, address(target), 0, _setFee(1), 0));
    }

    function test_noOpActionStillSpendsKey() public {
        // cancelling something that isn't queued is reported, not reverted: key 0 is spent either way
        assertFalse(_act(0, CANCEL, address(0), 0, "", keccak256("nothing")));
        assertEq(c.nonce(), 1);
        assertEq(c.pkh(), Lamport.pkh(MAIN, 1));
    }

    function test_replayAndWrongKeyFail() public {
        bytes32 next = Lamport.pkh(MAIN, 1);
        bytes32[2][256] memory sig = Lamport.sign(MAIN, 0, c.digest(SCHEDULE, address(target), 0, _setFee(1), 0, next));
        c.act(SCHEDULE, address(target), 0, _setFee(1), 0, next, sig);
        vm.expectRevert(); // key 0 is spent, and next can't equal the live key
        c.act(SCHEDULE, address(target), 0, _setFee(1), 0, next, sig);

        bytes32 next2 = Lamport.pkh(MAIN, 2);
        bytes32[2][256] memory bad = Lamport.sign(BACKUP, 1, c.digest(SCHEDULE, address(target), 0, _setFee(1), 0, next2));
        vm.expectRevert(HashwardController.BadSignature.selector);
        c.act(SCHEDULE, address(target), 0, _setFee(1), 0, next2, bad);
    }

    function test_signatureBindsEveryField() public {
        bytes32 next = Lamport.pkh(MAIN, 1);
        bytes32[2][256] memory sig = Lamport.sign(MAIN, 0, c.digest(SCHEDULE, address(target), 0, _setFee(1), 0, next));
        vm.expectRevert(HashwardController.BadSignature.selector);
        c.act(SCHEDULE, address(target), 0, _setFee(2), 0, next, sig); // different data
        vm.expectRevert(HashwardController.BadSignature.selector);
        c.act(SCHEDULE, address(target), 1, _setFee(1), 0, next, sig); // different value
        vm.expectRevert(HashwardController.BadSignature.selector);
        c.act(CANCEL_ALL, address(target), 0, _setFee(1), 0, next, sig); // different action
    }

    function test_settingsOnlyThroughTimelock() public {
        vm.expectRevert(HashwardController.OnlySelf.selector);
        c.setDelay(1 days);
        bytes memory d = abi.encodeCall(HashwardController.setDelay, (1 days));
        _act(0, SCHEDULE, address(c), 0, d, 0);
        vm.warp(block.timestamp + DELAY);
        c.execute(address(c), 0, d, 0);
        assertEq(c.delay(), 1 days);

        bytes memory tooShort = abi.encodeCall(HashwardController.setDelay, (10 minutes));
        _act(1, SCHEDULE, address(c), 0, tooShort, 0);
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert(); // bounds are enforced
        c.execute(address(c), 0, tooShort, 0);
    }

    function _startRecovery(uint32 bn) internal {
        bytes32 newPkh = Lamport.pkh(NEW_MAIN, 0);
        bytes32 nextB = Lamport.pkh(BACKUP, bn + 1);
        bytes32[2][256] memory sig = Lamport.sign(BACKUP, bn, c.backupDigest(newPkh, nextB));
        vm.prank(relayer);
        c.startRecovery(newPkh, nextB, sig);
    }

    function test_recoveryReplacesLostKeyAndVoidsQueue() public {
        _act(0, SCHEDULE, address(target), 0, _setFee(3), 0);
        _startRecovery(0);
        assertEq(c.backupNonce(), 1);
        vm.expectRevert(HashwardController.NotReady.selector);
        c.finishRecovery();
        vm.warp(block.timestamp + RDELAY);
        c.finishRecovery();
        assertEq(c.pkh(), Lamport.pkh(NEW_MAIN, 0));
        vm.expectRevert(HashwardController.NotQueued.selector); // the old key's queue is void
        c.execute(address(target), 0, _setFee(3), 0);

        // the new words now control it, continuing the nonce
        bytes32 next = Lamport.pkh(NEW_MAIN, 1);
        bytes32[2][256] memory sig = Lamport.sign(NEW_MAIN, 0, c.digest(SCHEDULE, address(target), 0, _setFee(4), 0, next));
        assertTrue(c.act(SCHEDULE, address(target), 0, _setFee(4), 0, next, sig));
    }

    function test_mainKeyVetoesRecovery() public {
        _startRecovery(0);
        assertTrue(_act(0, CANCEL_RECOVERY, address(0), 0, "", 0));
        vm.warp(block.timestamp + RDELAY);
        vm.expectRevert(HashwardController.NotQueued.selector);
        c.finishRecovery();
        assertEq(c.pkh(), Lamport.pkh(MAIN, 1));
    }

    function test_backupCantReuseKey() public {
        _startRecovery(0);
        bytes32 newPkh = Lamport.pkh(NEW_MAIN, 0);
        bytes32 nextB = Lamport.pkh(BACKUP, 1);
        bytes32[2][256] memory sig = Lamport.sign(BACKUP, 0, c.backupDigest(newPkh, nextB));
        vm.expectRevert();
        c.startRecovery(newPkh, nextB, sig);
    }

    function test_constructorBounds() public {
        vm.expectRevert(HashwardController.BadDelay.selector);
        new HashwardController(Lamport.pkh(MAIN, 0), Lamport.pkh(BACKUP, 0), 10 minutes, RDELAY);
        vm.expectRevert(HashwardController.BadNextKey.selector);
        new HashwardController(Lamport.pkh(MAIN, 0), Lamport.pkh(MAIN, 0), DELAY, RDELAY);
    }

    function test_holdsEth() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(c).call{value: 1 ether}("");
        assertTrue(ok);
        _act(0, SCHEDULE, alice, 0.4 ether, "", 0);
        vm.warp(block.timestamp + DELAY);
        c.execute(alice, 0.4 ether, "", 0);
        assertEq(alice.balance, 0.4 ether);
    }

    /// fuzz: no digest other than the signed one is accepted
    function testFuzz_otherDigestRejected(uint256 fee) public {
        vm.assume(fee != 1);
        bytes32 next = Lamport.pkh(MAIN, 1);
        bytes32[2][256] memory sig = Lamport.sign(MAIN, 0, c.digest(SCHEDULE, address(target), 0, _setFee(1), 0, next));
        vm.expectRevert(HashwardController.BadSignature.selector);
        c.act(SCHEDULE, address(target), 0, _setFee(fee), 0, next, sig);
    }
}
