// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LamportVerify} from "./LamportVerify.sol";

/// @title Hashward agent account
/// @notice An account an AI agent can run, inside limits only a Lamport one-time key can set.
///         - The owner is a Lamport key: it can do anything, one signature at a time, and every signature
///           commits to the next key.
///         - Agents are ordinary addresses (an agent's hot key) with a session: an expiry, a cap per call and a
///           cap per day on ETH. An agent may call only the exact (contract, function) pairs the owner allowed;
///           a plain ETH send to an address counts as function 0x00000000.
///         - Token transfers and approvals by an agent always draw on a per-token daily budget, even when the
///           function is allowed, so an allowance can't be turned into an unlimited approval.
///         - The owner revokes one agent, or every agent at once, with one signature. An agent can resign.
/// @dev    An agent key is elliptic-curve: if it leaks, or a quantum computer breaks it, the loss is bounded by
///         its allowlist, its caps and its expiry. The owner key, which sets those bounds, is hash-based.
contract HashwardAgentAccount {
    bytes32 public constant DOMAIN = keccak256("HASHWARD_AGENT_V1");
    uint256 public constant WINDOW = 1 days;
    bytes4 internal constant TRANSFER = 0xa9059cbb; // transfer(address,uint256)
    bytes4 internal constant APPROVE = 0x095ea7b3; // approve(address,uint256)
    bytes4 internal constant INCREASE_ALLOWANCE = 0x39509351; // increaseAllowance(address,uint256)

    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct Session {
        uint64 expiry;
        uint64 epoch;
        uint128 perCall;
        uint128 perDay;
        uint128 spent;
        uint64 windowStart;
    }

    struct Budget {
        uint128 perDay;
        uint128 spent;
        uint64 windowStart;
    }

    /// @notice Commitment to the owner's current one-time key, and how many keys have been used.
    bytes32 public pkh;
    uint256 public nonce;
    /// @notice Most ETH this account may hold (an unaudited contract: deposits are capped).
    uint256 public immutable cap;
    /// @notice Bumped by revokeAll: every session from an older epoch is dead.
    uint64 public epoch;

    mapping(address => Session) public sessions;
    /// @notice agent => target => selector => allowed (and the epoch it was granted in)
    mapping(address => mapping(address => mapping(bytes4 => uint64))) internal _allowed;
    /// @notice agent => token => daily budget for transfers and approvals
    mapping(address => mapping(address => Budget)) public budgets;

    event Deposited(address indexed from, uint256 amount, uint256 balance);
    event Acted(uint256 indexed nonce, bool ok, bytes32 nextPkh);
    event OwnerCallFailed(uint256 indexed nonce, bytes reason);
    event SessionSet(address indexed agent, uint256 expiry, uint256 perCall, uint256 perDay);
    event Allowed(address indexed agent, address indexed target, bytes4 indexed selector, bool allowed);
    event BudgetSet(address indexed agent, address indexed token, uint256 perDay);
    event Revoked(address indexed agent);
    event RevokedAll(uint256 epoch);
    event AgentCalled(address indexed agent, address indexed target, bytes4 indexed selector, uint256 value);

    error OverCap(uint256 balance, uint256 cap);
    error BadSignature();
    error BadNextKey();
    error OnlySelf();
    error NotAgent();
    error NotAllowed(address target, bytes4 selector);
    error OverPerCall();
    error OverPerDay();
    error OverBudget(address token);
    error BadSession();
    error CallFailed(uint256 index, bytes ret);
    error OutOfGas();

    constructor(bytes32 pkh0, uint256 cap_) payable {
        if (pkh0 == bytes32(0)) revert BadNextKey();
        pkh = pkh0;
        cap = cap_;
        if (msg.value > cap_) revert OverCap(msg.value, cap_);
        if (msg.value > 0) emit Deposited(msg.sender, msg.value, msg.value);
    }

    receive() external payable {
        if (address(this).balance > cap) revert OverCap(address(this).balance, cap);
        emit Deposited(msg.sender, msg.value, address(this).balance);
    }

    // ---------------------------------------------------------------- owner (Lamport)

    /// @notice The digest the owner's current key signs to run a batch and rotate to nextPkh.
    function digest(bytes calldata data, bytes32 nextPkh) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), nonce, keccak256(data), nextPkh));
    }

    /// @notice Run a batch (abi.encode(Call[])) signed by the owner's current one-time key. Anyone may relay it.
    ///         Settings are calls to this account itself. The batch is all or nothing; the key is spent either way.
    function act(bytes calldata data, bytes32 nextPkh, bytes32[2][256] calldata sig) external returns (bool ok) {
        if (nextPkh == bytes32(0) || nextPkh == pkh) revert BadNextKey();
        if (!LamportVerify.verify(digest(data, nextPkh), sig, pkh)) revert BadSignature();
        uint256 used = nonce;
        pkh = nextPkh;
        nonce = used + 1;
        uint256 g = gasleft();
        try this.runOwner(data) {
            ok = true;
        } catch (bytes memory err) {
            if (gasleft() < g / 63) revert OutOfGas(); // starved by the relayer: don't spend the key on nothing
            emit OwnerCallFailed(used, err);
        }
        emit Acted(used, ok, nextPkh);
    }

    function runOwner(bytes calldata data) external onlySelf {
        Call[] memory calls = abi.decode(data, (Call[]));
        for (uint256 i; i < calls.length; ++i) {
            (bool success, bytes memory ret) = calls[i].to.call{value: calls[i].value}(calls[i].data);
            if (!success) revert CallFailed(i, ret);
        }
    }

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    /// @notice Start or replace an agent's session. Its allowlist and budgets carry over only within the same epoch.
    function setSession(address agent, uint64 expiry, uint128 perCall, uint128 perDay) external onlySelf {
        if (agent == address(0) || agent == address(this) || expiry <= block.timestamp || perCall > perDay) revert BadSession();
        Session storage s = sessions[agent];
        (s.expiry, s.epoch, s.perCall, s.perDay) = (expiry, epoch, perCall, perDay);
        emit SessionSet(agent, expiry, perCall, perDay);
    }

    function allow(address agent, address target, bytes4 selector, bool allowed) external onlySelf {
        if (target == address(this)) revert NotAllowed(target, selector);
        _allowed[agent][target][selector] = allowed ? epoch + 1 : 0;
        emit Allowed(agent, target, selector, allowed);
    }

    function setBudget(address agent, address token, uint128 perDay) external onlySelf {
        Budget storage b = budgets[agent][token];
        b.perDay = perDay;
        if (b.spent > perDay) b.spent = perDay;
        emit BudgetSet(agent, token, perDay);
    }

    function revoke(address agent) external onlySelf {
        delete sessions[agent];
        emit Revoked(agent);
    }

    /// @notice Every agent stops at once; sessions and allowlists granted before are void.
    function revokeAll() external onlySelf {
        epoch += 1;
        emit RevokedAll(epoch);
    }

    // ---------------------------------------------------------------- agents

    /// @notice An agent's call, inside its session's allowlist and caps.
    function agentCall(address target, uint256 value, bytes calldata data) external returns (bytes memory ret) {
        Session memory s = sessions[msg.sender];
        if (s.expiry <= block.timestamp || s.epoch != epoch) revert NotAgent();
        if (data.length != 0 && data.length < 4) revert NotAllowed(target, bytes4(0));
        bytes4 sel = data.length == 0 ? bytes4(0) : bytes4(data[:4]);
        if (!isAllowed(msg.sender, target, sel)) revert NotAllowed(target, sel);

        if (value > s.perCall) revert OverPerCall();
        if (block.timestamp >= uint256(s.windowStart) + WINDOW) (s.spent, s.windowStart) = (0, uint64(block.timestamp));
        if (value > s.perDay - s.spent) revert OverPerDay();
        s.spent += uint128(value);
        sessions[msg.sender] = s;

        if (sel == TRANSFER || sel == APPROVE || sel == INCREASE_ALLOWANCE) {
            if (data.length < 68) revert NotAllowed(target, sel);
            (, uint256 amount) = abi.decode(data[4:68], (address, uint256));
            _spendBudget(msg.sender, target, amount);
        }

        bool ok;
        (ok, ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(0, ret);
        if ((sel == TRANSFER || sel == APPROVE) && ret.length == 32 && !abi.decode(ret, (bool))) revert CallFailed(0, ret);
        emit AgentCalled(msg.sender, target, sel, value);
    }

    /// @notice An agent gives up its own session.
    function resign() external {
        delete sessions[msg.sender];
        emit Revoked(msg.sender);
    }

    function _spendBudget(address agent, address token, uint256 amount) internal {
        Budget memory b = budgets[agent][token];
        if (b.perDay == 0) revert OverBudget(token);
        if (block.timestamp >= uint256(b.windowStart) + WINDOW) (b.spent, b.windowStart) = (0, uint64(block.timestamp));
        if (amount > b.perDay - b.spent) revert OverBudget(token);
        b.spent += uint128(amount);
        budgets[agent][token] = b;
    }

    // ---------------------------------------------------------------- reads

    function isAllowed(address agent, address target, bytes4 selector) public view returns (bool) {
        return _allowed[agent][target][selector] == epoch + 1;
    }

    function isActive(address agent) public view returns (bool) {
        Session memory s = sessions[agent];
        return s.expiry > block.timestamp && s.epoch == epoch;
    }

    /// @notice ETH an agent can still spend today (0 if its session is not active).
    function ethLeft(address agent) external view returns (uint256) {
        Session memory s = sessions[agent];
        if (!isActive(agent)) return 0;
        return block.timestamp >= uint256(s.windowStart) + WINDOW ? s.perDay : s.perDay - s.spent;
    }

    function budgetLeft(address agent, address token) external view returns (uint256) {
        Budget memory b = budgets[agent][token];
        return block.timestamp >= uint256(b.windowStart) + WINDOW ? b.perDay : b.perDay - b.spent;
    }

    // ---------------------------------------------------------------- token receivers

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(address, address, uint256[] calldata, uint256[] calldata, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }
}

/// @title Hashward agent account factory
/// @notice One account per first owner key, at an address anyone can compute from it.
contract HashwardAgentAccountFactory {
    uint256 public immutable cap;

    event AccountCreated(address indexed account, bytes32 indexed pkh0);

    constructor(uint256 cap_) {
        cap = cap_;
    }

    function create(bytes32 pkh0) external payable returns (HashwardAgentAccount a) {
        a = new HashwardAgentAccount{salt: pkh0, value: msg.value}(pkh0, cap);
        emit AccountCreated(address(a), pkh0);
    }

    function accountAddress(bytes32 pkh0) external view returns (address) {
        bytes32 init = keccak256(abi.encodePacked(type(HashwardAgentAccount).creationCode, abi.encode(pkh0, cap)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), pkh0, init)))));
    }
}
