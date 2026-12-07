// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {HashwardTripwire} from "../src/HashwardTripwire.sol";
import {HashwardVault, HashwardVaultFactory} from "../src/HashwardVault.sol";

contract Tok {
    string public symbol = "TOK";
    uint8 public decimals = 18;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    function mint(address to, uint256 v) external { balanceOf[to] += v; }
    function transfer(address t, uint256 v) external returns (bool) { balanceOf[msg.sender] -= v; balanceOf[t] += v; return true; }
    function approve(address s, uint256 v) external returns (bool) { allowance[msg.sender][s] = v; emit Approval(msg.sender, s, v); return true; }
    function transferFrom(address f, address t, uint256 v) external returns (bool) {
        allowance[f][msg.sender] -= v; balanceOf[f] -= v; balanceOf[t] += v; return true;
    }
}

contract HashwardTripwireTest is Test {
    HashwardTripwire tw;
    Tok tok;
    uint256 canaryKey = 0xC0FFEE;
    address canary;
    address guardian = makeAddr("guardian");
    address owner = makeAddr("owner");
    address vault;
    address vault2;
    address vault3;
    address attacker = makeAddr("attacker");

    function setUp() public {
        canary = vm.addr(canaryKey);
        vm.deal(canary, 1 ether);
        HashwardVaultFactory f = new HashwardVaultFactory(0.1 ether);
        vault = address(f.create(keccak256("k1")));
        vault2 = address(f.create(keccak256("k2")));
        vault3 = address(f.create(keccak256("k3")));
        tw = new HashwardTripwire(canary, guardian, vault.codehash);
        tok = new Tok();
        tok.mint(owner, 1000);
        vm.startPrank(owner);
        tok.approve(address(tw), type(uint256).max);
        tw.setVault(vault);
        vm.stopPrank();
    }

    function test_nothingMovesBeforeTrip() public {
        vm.expectRevert(HashwardTripwire.NotTripped.selector);
        tw.rescue(address(tok), owner);
        vm.prank(attacker);
        vm.expectRevert(HashwardTripwire.NotTrippable.selector);
        tw.trip("fake");
    }

    function test_canaryMoveLetsAnyoneTripAndRescue() public {
        vm.prank(canary);
        payable(attacker).transfer(0.5 ether); // the "quantum attacker" drains the canary
        assertFalse(tw.canaryAlive());
        vm.prank(attacker);
        tw.trip("anything");
        assertEq(tw.tripReason(), "on-chain canary moved");
        vm.prank(attacker); // even the attacker calling rescue only helps the owner
        assertEq(tw.rescue(address(tok), owner), 1000);
        assertEq(tok.balanceOf(vault), 1000);
        assertEq(tok.balanceOf(attacker), 0);
    }

    function test_guardianTripsForOffChainCanary() public {
        vm.prank(guardian);
        tw.trip("block 9 coinbase spent");
        assertTrue(tw.tripped());
        assertEq(tw.tripReason(), "block 9 coinbase spent");
        tw.rescue(address(tok), owner);
        assertEq(tok.balanceOf(vault), 1000);
    }

    function test_vaultChangeIsDelayed() public {
        vm.prank(owner); // e.g. a forged owner signature trying to redirect
        tw.setVault(vault2);
        assertEq(tw.vaultOf(owner), vault);
        vm.prank(guardian);
        tw.trip("x");
        tw.rescue(address(tok), owner);
        assertEq(tok.balanceOf(vault), 1000); // still the original vault
        vm.warp(block.timestamp + 7 days);
        assertEq(tw.vaultOf(owner), vault2);
    }

    function test_maturedChangeIsKeptWhenAnotherIsQueued() public {
        vm.startPrank(owner);
        tw.setVault(vault2);
        vm.warp(block.timestamp + 7 days + 1);
        assertEq(tw.vaultOf(owner), vault2);
        tw.setVault(vault3); // queueing a new change must not fall back to the first vault
        vm.stopPrank();
        assertEq(tw.vaultOf(owner), vault2);
        vm.warp(block.timestamp + 7 days + 1);
        assertEq(tw.vaultOf(owner), vault3);
    }

    function test_onlyHashwardVaultsRegister() public {
        vm.prank(owner);
        vm.expectRevert(HashwardTripwire.NotAVault.selector);
        tw.setVault(address(tok)); // a contract, but not a vault
        vm.prank(owner);
        vm.expectRevert(HashwardTripwire.NotAVault.selector);
        tw.setVault(attacker); // an EOA
    }

    function test_rescueRespectsAllowanceAndSkipsFailures() public {
        address other = makeAddr("other");
        tok.mint(other, 500);
        vm.startPrank(other);
        tok.approve(address(tw), 200);
        tw.setVault(vault2);
        vm.stopPrank();
        vm.prank(guardian);
        tw.trip("x");
        address[] memory tokens = new address[](3);
        address[] memory owners = new address[](3);
        (tokens[0], owners[0]) = (address(tok), owner);
        (tokens[1], owners[1]) = (address(tok), other);
        (tokens[2], owners[2]) = (address(tok), makeAddr("unregistered"));
        assertEq(tw.rescueMany(tokens, owners), 2);
        assertEq(tok.balanceOf(other), 300); // only the approved 200 moved
    }

    function test_tripIsOneWayAndIdempotent() public {
        vm.prank(guardian);
        tw.trip("first");
        vm.prank(guardian);
        tw.trip("second");
        assertEq(tw.tripReason(), "first");
    }
}
