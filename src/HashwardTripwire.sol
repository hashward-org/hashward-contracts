// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

interface IERC20Min {
    function balanceOf(address) external view returns (uint256);
    function allowance(address, address) external view returns (uint256);
}

/// @title Hashward Q-Day Tripwire
/// @notice Pre-authorised escape into your Hashward vault, fired only when a quantum attack is seen.
///         You approve tokens to this contract and register your vault. Nothing moves until the tripwire
///         is tripped; after that anyone may call rescue, which can only move your approved tokens into the
///         vault you registered. A false trip is harmless: the worst case puts your tokens in your own vault.
/// @dev    Tripped when the canary (an address whose public key is published and whose private key was
///         destroyed, so only a key-breaking attacker can move it) drops below its starting balance, or when
///         the guardian reports an off-chain canary (e.g. Satoshi-era coins moving). Changing a registered
///         vault takes VAULT_DELAY, so a forged owner signature can't redirect a rescue before it fires.
contract HashwardTripwire {
    uint256 public constant VAULT_DELAY = 7 days;

    /// @notice On-chain canary and the balance it was deployed with.
    address public immutable canary;
    uint256 public immutable canaryFloor;
    /// @notice May trip for an off-chain canary. Can never move funds or pick destinations.
    address public immutable guardian;
    /// @notice Runtime code hash every Hashward vault shares: only a real vault can be registered.
    bytes32 public immutable vaultCodeHash;

    bool public tripped;
    uint256 public trippedAt;
    string public tripReason;

    struct Reg {
        address vault;
        address pendingVault;
        uint64 pendingAt;
    }

    mapping(address => Reg) public regs;

    event Registered(address indexed owner, address indexed vault);
    event VaultChangeQueued(address indexed owner, address indexed vault, uint256 activeAt);
    event Tripped(address indexed by, string reason);
    event Rescued(address indexed owner, address indexed token, address indexed vault, uint256 amount);

    error NotTripped();
    error NotTrippable();
    error NoVault();
    error TransferFailed();
    error NotAVault();

    constructor(address canary_, address guardian_, bytes32 vaultCodeHash_) {
        canary = canary_;
        canaryFloor = canary_.balance;
        guardian = guardian_;
        vaultCodeHash = vaultCodeHash_;
    }

    /// @notice Register (first time: immediately) or change (after VAULT_DELAY) the vault rescues go to.
    function setVault(address vault) external {
        if (vault == address(0)) revert NoVault();
        if (vault.codehash != vaultCodeHash) revert NotAVault();
        Reg storage r = regs[msg.sender];
        // a change whose delay has passed becomes the vault before anything new is queued
        if (r.pendingVault != address(0) && block.timestamp >= r.pendingAt) {
            r.vault = r.pendingVault;
            r.pendingVault = address(0);
            r.pendingAt = 0;
        }
        if (r.vault == address(0)) {
            r.vault = vault;
            emit Registered(msg.sender, vault);
        } else {
            r.pendingVault = vault;
            r.pendingAt = uint64(block.timestamp + VAULT_DELAY);
            emit VaultChangeQueued(msg.sender, vault, r.pendingAt);
        }
    }

    /// @notice The vault a rescue would use right now (applies a queued change once its delay has passed).
    function vaultOf(address owner) public view returns (address) {
        Reg memory r = regs[owner];
        if (r.pendingVault != address(0) && block.timestamp >= r.pendingAt) return r.pendingVault;
        return r.vault;
    }

    function canaryAlive() public view returns (bool) {
        return canary.balance >= canaryFloor;
    }

    /// @notice Anyone may trip once the on-chain canary has moved; the guardian may trip for an off-chain one.
    function trip(string calldata reason) external {
        if (tripped) return;
        if (canaryAlive() && msg.sender != guardian) revert NotTrippable();
        tripped = true;
        trippedAt = block.timestamp;
        tripReason = canaryAlive() ? reason : "on-chain canary moved";
        emit Tripped(msg.sender, tripReason);
    }

    /// @notice After a trip, move an owner's approved tokens into that owner's registered vault. Callable by anyone.
    function rescue(address token, address owner) public returns (uint256 amount) {
        if (!tripped) revert NotTripped();
        address vault = vaultOf(owner);
        if (vault == address(0)) revert NoVault();
        uint256 bal = IERC20Min(token).balanceOf(owner);
        uint256 allowed = IERC20Min(token).allowance(owner, address(this));
        amount = bal < allowed ? bal : allowed;
        if (amount == 0) return 0;
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(0x23b872dd, owner, vault, amount)); // transferFrom
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) revert TransferFailed();
        emit Rescued(owner, token, vault, amount);
    }

    /// @notice Rescue many (token, owner) pairs in one call; a failing pair is skipped, not reverted.
    function rescueMany(address[] calldata tokens, address[] calldata owners) external returns (uint256 moved) {
        for (uint256 i; i < tokens.length; ++i) {
            try this.rescue(tokens[i], owners[i]) returns (uint256 a) {
                if (a > 0) ++moved;
            } catch {}
        }
    }
}
