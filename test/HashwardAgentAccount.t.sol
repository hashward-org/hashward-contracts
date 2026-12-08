// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {HashwardAgentAccount, HashwardAgentAccountFactory} from "../src/HashwardAgentAccount.sol";
import {DrillToken} from "../src/DrillToken.sol";
import {Lamport} from "./Lamport.sol";

/// A stand-in for a contract an agent works with (a game, a market, a payroll contract).
contract Market {
    uint256 public bought;
    function buy(uint256 n) external payable {
        bought += n;
    }
    function rug() external pure {}
}

/// A token with OpenZeppelin's increaseAllowance, the third way to hand out spending power.
contract AllowanceToken {
    mapping(address => mapping(address => uint256)) public allowance;
    function increaseAllowance(address s, uint256 v) external returns (bool) {
        allowance[msg.sender][s] += v;
        return true;
    }
}

/// A token that reports failure by returning false instead of reverting.
contract FalseToken {
    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}

contract HashwardAgentAccountTest is Test {
    bytes32 constant SEED = keccak256("owner words");
    HashwardAgentAccountFactory factory;
    HashwardAgentAccount a;
    DrillToken token;
    Market market;
    address agent = makeAddr("agent");
    address other = makeAddr("other");
    address bob = makeAddr("bob");
    uint32 n;

    function setUp() public {
        factory = new HashwardAgentAccountFactory(1 ether);
        a = factory.create{value: 0.5 ether}(Lamport.pkh(SEED, 0));
        token = new DrillToken(address(a), 1000 ether);
        market = new Market();
        vm.warp(1_000_000);
    }

    // ------------------------------------------------------------ owner helpers

    function _owner(HashwardAgentAccount.Call[] memory cs) internal returns (bool ok) {
        bytes memory d = abi.encode(cs);
        bytes32 next = Lamport.pkh(SEED, n + 1);
        ok = a.act(d, next, Lamport.sign(SEED, n, a.digest(d, next)));
        n += 1;
    }

    function _self(bytes memory data) internal view returns (HashwardAgentAccount.Call[] memory cs) {
        cs = new HashwardAgentAccount.Call[](1);
        cs[0] = HashwardAgentAccount.Call(address(a), 0, data);
    }

    /// one owner signature: a session, three allowed functions and a token budget
    function _setUpAgent() internal {
        HashwardAgentAccount.Call[] memory cs = new HashwardAgentAccount.Call[](5);
        cs[0] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.setSession, (agent, uint64(block.timestamp + 7 days), 0.05 ether, 0.1 ether)));
        cs[1] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.allow, (agent, address(market), Market.buy.selector, true)));
        cs[2] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.allow, (agent, bob, bytes4(0), true)));
        cs[3] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.allow, (agent, address(token), DrillToken.transfer.selector, true)));
        cs[4] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.setBudget, (agent, address(token), 10 ether)));
        assertTrue(_owner(cs));
    }

    // ------------------------------------------------------------ owner

    function test_addressIsPredictable() public view {
        assertEq(factory.accountAddress(Lamport.pkh(SEED, 0)), address(a));
        assertEq(a.cap(), 1 ether);
    }

    function test_ownerSendsAndRotates() public {
        HashwardAgentAccount.Call[] memory cs = new HashwardAgentAccount.Call[](1);
        cs[0] = HashwardAgentAccount.Call(bob, 0.2 ether, "");
        assertTrue(_owner(cs));
        assertEq(bob.balance, 0.2 ether);
        assertEq(a.nonce(), 1);
        assertEq(a.pkh(), Lamport.pkh(SEED, 1));
    }

    function test_ownerBatchIsAllOrNothing() public {
        HashwardAgentAccount.Call[] memory cs = new HashwardAgentAccount.Call[](2);
        cs[0] = HashwardAgentAccount.Call(bob, 0.1 ether, "");
        cs[1] = HashwardAgentAccount.Call(bob, 5 ether, ""); // more than it holds
        assertFalse(_owner(cs));
        assertEq(bob.balance, 0);
        assertEq(a.nonce(), 1); // key spent anyway
    }

    function test_onlyOwnerChangesSettings() public {
        vm.expectRevert(HashwardAgentAccount.OnlySelf.selector);
        a.setSession(agent, uint64(block.timestamp + 1 days), 1, 1);
        vm.prank(agent);
        vm.expectRevert(HashwardAgentAccount.OnlySelf.selector);
        a.allow(agent, bob, bytes4(0), true);
    }

    function test_capHolds() public {
        vm.deal(bob, 1 ether);
        vm.prank(bob);
        (bool ok,) = address(a).call{value: 0.6 ether}("");
        assertFalse(ok);
    }

    // ------------------------------------------------------------ agent

    function test_agentWorksInsideItsRules() public {
        _setUpAgent();
        vm.startPrank(agent);
        a.agentCall(address(market), 0.03 ether, abi.encodeCall(Market.buy, (3)));
        a.agentCall(bob, 0.02 ether, "");
        a.agentCall(address(token), 0, abi.encodeCall(DrillToken.transfer, (bob, 4 ether)));
        vm.stopPrank();
        assertEq(market.bought(), 3);
        assertEq(bob.balance, 0.02 ether);
        assertEq(token.balanceOf(bob), 4 ether);
        assertEq(a.ethLeft(agent), 0.05 ether);
        assertEq(a.budgetLeft(agent, address(token)), 6 ether);
    }

    function test_strangerIsNotAnAgent() public {
        _setUpAgent();
        vm.prank(other);
        vm.expectRevert(HashwardAgentAccount.NotAgent.selector);
        a.agentCall(bob, 0.01 ether, "");
    }

    function test_onlyAllowedFunctions() public {
        _setUpAgent();
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.NotAllowed.selector, address(market), Market.rug.selector));
        a.agentCall(address(market), 0, abi.encodeCall(Market.rug, ()));
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.NotAllowed.selector, other, bytes4(0)));
        a.agentCall(other, 0.01 ether, "");
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.NotAllowed.selector, address(a), bytes4(0)));
        a.agentCall(address(a), 0, "");
        vm.stopPrank();
    }

    function test_perCallAndPerDayCaps() public {
        _setUpAgent();
        vm.startPrank(agent);
        vm.expectRevert(HashwardAgentAccount.OverPerCall.selector);
        a.agentCall(bob, 0.06 ether, "");
        a.agentCall(bob, 0.05 ether, "");
        a.agentCall(bob, 0.05 ether, "");
        vm.expectRevert(HashwardAgentAccount.OverPerDay.selector);
        a.agentCall(bob, 1, "");
        vm.warp(block.timestamp + 1 days);
        a.agentCall(bob, 0.05 ether, "");
        vm.stopPrank();
        assertEq(bob.balance, 0.15 ether);
    }

    function test_tokenBudget() public {
        _setUpAgent();
        vm.startPrank(agent);
        a.agentCall(address(token), 0, abi.encodeCall(DrillToken.transfer, (bob, 10 ether)));
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.OverBudget.selector, address(token)));
        a.agentCall(address(token), 0, abi.encodeCall(DrillToken.transfer, (bob, 1)));
        vm.stopPrank();
    }

    function test_approvalAlwaysNeedsABudget() public {
        _setUpAgent();
        // the owner allows approve on a token with no budget: still refused
        DrillToken t2 = new DrillToken(address(a), 100 ether);
        _owner(_self(abi.encodeCall(a.allow, (agent, address(t2), DrillToken.approve.selector, true))));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.OverBudget.selector, address(t2)));
        a.agentCall(address(t2), 0, abi.encodeCall(DrillToken.approve, (other, type(uint256).max)));
        // and an approval counts against the token's budget like a transfer
        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.NotAllowed.selector, address(token), DrillToken.approve.selector));
        a.agentCall(address(token), 0, abi.encodeCall(DrillToken.approve, (other, 1)));
        vm.stopPrank();
    }

    function test_increaseAllowanceDrawsOnBudget() public {
        _setUpAgent();
        AllowanceToken t = new AllowanceToken();
        HashwardAgentAccount.Call[] memory cs = new HashwardAgentAccount.Call[](2);
        cs[0] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.allow, (agent, address(t), AllowanceToken.increaseAllowance.selector, true)));
        cs[1] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.setBudget, (agent, address(t), 5 ether)));
        assertTrue(_owner(cs));
        vm.startPrank(agent);
        a.agentCall(address(t), 0, abi.encodeCall(AllowanceToken.increaseAllowance, (other, 3 ether)));
        assertEq(a.budgetLeft(agent, address(t)), 2 ether);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.OverBudget.selector, address(t)));
        a.agentCall(address(t), 0, abi.encodeCall(AllowanceToken.increaseAllowance, (other, 3 ether)));
        vm.stopPrank();
        assertEq(t.allowance(address(a), other), 3 ether);
    }

    function test_tokenReturningFalseReverts() public {
        _setUpAgent();
        FalseToken t = new FalseToken();
        HashwardAgentAccount.Call[] memory cs = new HashwardAgentAccount.Call[](2);
        cs[0] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.allow, (agent, address(t), FalseToken.transfer.selector, true)));
        cs[1] = HashwardAgentAccount.Call(address(a), 0, abi.encodeCall(a.setBudget, (agent, address(t), 5 ether)));
        assertTrue(_owner(cs));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.CallFailed.selector, 0, abi.encode(false)));
        a.agentCall(address(t), 0, abi.encodeCall(FalseToken.transfer, (bob, 1 ether)));
        // the failed call did not use up the budget
        assertEq(a.budgetLeft(agent, address(t)), 5 ether);
    }

    function test_truncatedTokenCallRefused() public {
        _setUpAgent();
        bytes memory short = abi.encodePacked(DrillToken.transfer.selector, bytes32(uint256(uint160(bob))));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.NotAllowed.selector, address(token), DrillToken.transfer.selector));
        a.agentCall(address(token), 0, short);
    }

    function test_sessionExpires() public {
        _setUpAgent();
        vm.warp(block.timestamp + 7 days);
        vm.prank(agent);
        vm.expectRevert(HashwardAgentAccount.NotAgent.selector);
        a.agentCall(bob, 1, "");
    }

    function test_ownerRevokesOne() public {
        _setUpAgent();
        _owner(_self(abi.encodeCall(a.revoke, (agent))));
        vm.prank(agent);
        vm.expectRevert(HashwardAgentAccount.NotAgent.selector);
        a.agentCall(bob, 1, "");
    }

    function test_revokeAllVoidsSessionsAndAllowlists() public {
        _setUpAgent();
        _owner(_self(abi.encodeCall(a.revokeAll, ())));
        assertFalse(a.isActive(agent));
        assertFalse(a.isAllowed(agent, bob, bytes4(0)));
        // a new session alone does not bring the old allowlist back
        _owner(_self(abi.encodeCall(a.setSession, (agent, uint64(block.timestamp + 1 days), 0.05 ether, 0.1 ether))));
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(HashwardAgentAccount.NotAllowed.selector, bob, bytes4(0)));
        a.agentCall(bob, 1, "");
    }

    function test_agentResigns() public {
        _setUpAgent();
        vm.prank(agent);
        a.resign();
        assertFalse(a.isActive(agent));
    }

    function test_badSessionRejected() public {
        // perCall above perDay, or already expired: the owner's batch fails, nothing is set
        assertFalse(_owner(_self(abi.encodeCall(a.setSession, (agent, uint64(block.timestamp + 1 days), 2 ether, 1 ether)))));
        assertFalse(_owner(_self(abi.encodeCall(a.setSession, (agent, uint64(block.timestamp), 1, 1)))));
        assertFalse(a.isActive(agent));
    }

    function test_keyCannotBeReplayed() public {
        HashwardAgentAccount.Call[] memory cs = new HashwardAgentAccount.Call[](1);
        cs[0] = HashwardAgentAccount.Call(bob, 0.01 ether, "");
        bytes memory d = abi.encode(cs);
        bytes32[2][256] memory sig = Lamport.sign(SEED, 0, a.digest(d, Lamport.pkh(SEED, 1)));
        a.act(d, Lamport.pkh(SEED, 1), sig);
        vm.expectRevert(HashwardAgentAccount.BadSignature.selector);
        a.act(d, Lamport.pkh(SEED, 2), sig);
    }

    function testFuzz_agentNeverExceedsDailyCap(uint96[6] memory amounts) public {
        _setUpAgent();
        uint256 sent;
        for (uint256 i; i < amounts.length; ++i) {
            uint256 v = uint256(amounts[i]) % 0.06 ether;
            vm.prank(agent);
            try a.agentCall(bob, v, "") {
                sent += v;
            } catch {}
        }
        assertLe(sent, 0.1 ether);
        assertEq(bob.balance, sent);
    }

    function testFuzz_agentNeverExceedsTokenBudget(uint96[6] memory amounts, uint8 days_) public {
        _setUpAgent();
        uint256 sent;
        for (uint256 i; i < amounts.length; ++i) {
            uint256 v = uint256(amounts[i]) % 12 ether;
            vm.prank(agent);
            try a.agentCall(address(token), 0, abi.encodeCall(DrillToken.transfer, (bob, v))) {
                sent += v;
            } catch {}
        }
        assertLe(sent, 10 ether);
        assertEq(token.balanceOf(bob), sent);
        // a new day brings the full budget back, never more
        vm.warp(block.timestamp + 1 days + uint256(days_) * 1 hours);
        assertEq(a.budgetLeft(agent, address(token)), 10 ether);
    }
}
