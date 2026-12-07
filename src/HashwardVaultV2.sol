// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LamportVerify} from "./LamportVerify.sol";

/// @title Hashward Vault v2
/// @notice A vault owned by a Lamport one-time key, with spending rules around it:
///         - Daily limits. Plain ETH sends and ERC-20 `transfer`s that fit the day's limit for that asset
///           run at once. Everything else (over the limit, approvals, contract calls, settings) waits in
///           public for `delay`, then anyone may run it.
///         - Batches. One signature runs many calls, all or nothing.
///         - Guardians. Addresses (ideally other Hashward vaults) that, once `threshold` of them agree, can
///           cancel a queued call, lock instant spending for a week, or start a recovery to new words.
///           The main key can veto a recovery while it waits.
///         - Sign-in. Plain-text messages (EIP-191) the key signs on-chain count as the vault's signature
///           for ERC-1271. Typed-data hashes (EIP-712, used by Permit2 and order books) can only be
///           approved through the queue, so a signature can never get around the limits.
/// @dev    No ECDSA key has any authority over funds: whoever relays a transaction only pays gas.
///         A signature that reaches the chain spends its key even when its action can't apply.
contract HashwardVaultV2 {
    bytes32 public constant DOMAIN = keccak256("HASHWARD_VAULT_V2");

    // main-key actions
    uint8 public constant CALL = 1; // data = abi.encode(Call[]), arg = salt
    uint8 public constant CANCEL = 2; // arg = queued call id
    uint8 public constant CANCEL_ALL = 3;
    uint8 public constant CANCEL_RECOVERY = 4;
    uint8 public constant SIGN_MESSAGE = 5; // data = the plain-text message

    // guardian proposals
    uint8 public constant G_CANCEL = 1; // arg = queued call id
    uint8 public constant G_LOCK = 2;
    uint8 public constant G_RECOVER = 3; // arg = new key commitment

    // what an action did
    uint8 public constant NONE = 0;
    uint8 public constant RAN = 1;
    uint8 public constant QUEUED = 2;
    uint8 public constant FAILED = 3;
    uint8 public constant DONE = 4;

    uint256 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 30 days;
    uint256 public constant GRACE = 14 days;
    uint256 public constant WINDOW = 1 days;
    uint256 public constant LOCK_TIME = 7 days;
    uint256 public constant MAX_GUARDIANS = 8;
    bytes4 internal constant ERC1271_MAGIC = 0x1626ba7e;
    bytes4 internal constant TRANSFER = 0xa9059cbb; // transfer(address,uint256)

    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct Config {
        uint256 delay;
        uint256 recoveryDelay;
        address[] guardians;
        uint256 threshold;
        uint256 ethPerDay;
    }

    struct Limit {
        uint128 perDay;
        uint128 spent;
        uint64 windowStart;
    }

    struct Op {
        uint64 eta;
        uint64 epoch;
    }

    struct Recovery {
        bytes32 newPkh;
        uint64 eta;
    }

    /// @notice Commitment to the current one-time key, and how many keys have been used.
    bytes32 public pkh;
    uint256 public nonce;
    /// @notice Most ETH this vault may hold (an unaudited contract: deposits are capped).
    uint256 public immutable cap;

    uint256 public delay;
    uint256 public recoveryDelay;
    /// @notice Bumped by CANCEL_ALL and by a finished recovery: every call queued in an older epoch is void.
    uint256 public epoch;
    /// @notice Until this time nothing runs at once; every call waits in the queue.
    uint256 public lockedUntil;

    /// @notice Daily limit per asset; address(0) is ETH.
    mapping(address => Limit) public limits;
    mapping(bytes32 => Op) public ops;
    /// @notice Hashes this vault has signed, for ERC-1271.
    mapping(bytes32 => bool) public signedHashes;
    Recovery public recovery;

    address[] internal _guardians;
    mapping(address => bool) public isGuardian;
    uint256 public threshold;
    /// @notice Bumped when the guardian set changes or a proposal passes: support given before is void.
    uint256 public guardianEpoch;
    mapping(bytes32 => uint256) public supportOf;
    mapping(bytes32 => mapping(address => bool)) public supported;

    event Deposited(address indexed from, uint256 amount, uint256 balance);
    event Acted(uint256 indexed nonce, uint8 indexed action, uint8 result, bytes32 nextPkh);
    event Ran(bytes32 indexed id);
    event RunFailed(bytes32 indexed id, bytes reason);
    event Scheduled(bytes32 indexed id, bytes data, bytes32 salt, uint256 eta);
    event Cancelled(bytes32 indexed id);
    event CancelledAll(uint256 epoch);
    event Executed(bytes32 indexed id);
    event MessageSigned(bytes32 indexed hash);
    event HashApproved(bytes32 indexed hash, bool approved);
    event Supported(address indexed guardian, uint8 indexed kind, bytes32 arg, uint256 support);
    event Locked(uint256 until);
    event RecoveryStarted(bytes32 newPkh, uint256 eta);
    event RecoveryCancelled();
    event RecoveryFinished(bytes32 newPkh);
    event LimitChanged(address indexed asset, uint256 perDay);
    event DelayChanged(uint256 delay);
    event RecoveryDelayChanged(uint256 recoveryDelay);
    event GuardiansChanged(address[] guardians, uint256 threshold);

    error OverCap(uint256 balance, uint256 cap);
    error BadSignature();
    error BadNextKey();
    error BadDelay();
    error BadGuardians();
    error BadLimit();
    error NotInstant();
    error NotReady();
    error Expired();
    error NotQueued();
    error OnlySelf();
    error NotGuardian();
    error AlreadySupported();
    error CallFailed(uint256 index, bytes ret);
    error OutOfGas();

    constructor(bytes32 pkh0, uint256 cap_, Config memory cfg) payable {
        if (pkh0 == bytes32(0)) revert BadNextKey();
        pkh = pkh0;
        cap = cap_;
        if (msg.value > cap_) revert OverCap(msg.value, cap_);
        _setDelay(cfg.delay);
        _setRecoveryDelay(cfg.recoveryDelay);
        _setGuardians(cfg.guardians, cfg.threshold);
        _setLimit(address(0), cfg.ethPerDay);
        if (msg.value > 0) emit Deposited(msg.sender, msg.value, msg.value);
    }

    receive() external payable {
        if (address(this).balance > cap) revert OverCap(address(this).balance, cap);
        emit Deposited(msg.sender, msg.value, address(this).balance);
    }

    // ---------------------------------------------------------------- main key

    /// @notice The digest the current key signs for an action.
    function digest(uint8 action, bytes calldata data, bytes32 arg, bytes32 nextPkh) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), nonce, action, keccak256(data), arg, nextPkh));
    }

    /// @notice The id of a batch: what runs, not when.
    function opId(bytes calldata data, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(keccak256(data), salt));
    }

    /// @notice Run one action signed by the current one-time key and rotate to nextPkh. Anyone may relay it.
    function act(uint8 action, bytes calldata data, bytes32 arg, bytes32 nextPkh, bytes32[2][256] calldata sig)
        external
        returns (uint8 result)
    {
        if (nextPkh == bytes32(0) || nextPkh == pkh) revert BadNextKey();
        if (!LamportVerify.verify(digest(action, data, arg, nextPkh), sig, pkh)) revert BadSignature();
        uint256 used = nonce;
        pkh = nextPkh;
        nonce = used + 1;

        // from here the key is spent: an action that can't apply is reported, never reverted
        if (action == CALL) {
            result = _call(data, arg);
        } else if (action == CANCEL) {
            if (_cancel(arg)) result = DONE;
        } else if (action == CANCEL_ALL) {
            epoch += 1;
            emit CancelledAll(epoch);
            result = DONE;
        } else if (action == CANCEL_RECOVERY) {
            if (recovery.eta != 0) {
                delete recovery;
                emit RecoveryCancelled();
                result = DONE;
            }
        } else if (action == SIGN_MESSAGE) {
            if (block.timestamp >= lockedUntil) {
                bytes32 h = personalHash(data);
                signedHashes[h] = true;
                emit MessageSigned(h);
                result = DONE;
            }
        }
        emit Acted(used, action, result, nextPkh);
    }

    function _call(bytes calldata data, bytes32 salt) internal returns (uint8) {
        bytes32 id = opId(data, salt);
        uint256 g = gasleft();
        try this.runNow(data) {
            emit Ran(id);
            return RAN;
        } catch (bytes memory err) {
            // starved of gas by whoever relayed it: revert, so the key is not spent on a run that never had a chance
            if (gasleft() < g / 63) revert OutOfGas();
            if (err.length != 4 || bytes4(err) != NotInstant.selector) {
                emit RunFailed(id, err);
                return FAILED;
            }
        }
        Op memory o = ops[id];
        if (o.eta != 0 && o.epoch == epoch) return NONE; // already queued
        uint256 eta = block.timestamp + delay;
        ops[id] = Op(uint64(eta), uint64(epoch));
        emit Scheduled(id, data, salt, eta);
        return QUEUED;
    }

    /// @dev Spend the day's allowance and run a batch now, or revert NotInstant so it gets queued.
    ///      Reverting undoes both the allowance and the calls.
    function runNow(bytes calldata data) external onlySelf {
        if (block.timestamp < lockedUntil) revert NotInstant();
        Call[] memory calls = abi.decode(data, (Call[]));
        if (calls.length == 0) revert NotInstant();
        for (uint256 i; i < calls.length; ++i) {
            (address asset, uint256 amount) = _instantSpend(calls[i]);
            _consume(asset, amount);
        }
        _runAll(calls, true);
    }

    /// @dev Which allowance a call draws on, or NotInstant when it has to wait.
    function _instantSpend(Call memory c) internal view returns (address asset, uint256 amount) {
        if (c.to == address(this)) revert NotInstant();
        if (c.data.length == 0) return (address(0), c.value);
        if (c.value == 0 && c.data.length == 68 && bytes4(c.data) == TRANSFER) {
            bytes memory d = c.data;
            assembly {
                amount := mload(add(d, 68))
            }
            return (c.to, amount);
        }
        revert NotInstant();
    }

    function _consume(address asset, uint256 amount) internal {
        Limit memory l = limits[asset];
        if (l.perDay == 0) revert NotInstant();
        if (block.timestamp >= uint256(l.windowStart) + WINDOW) {
            l.spent = 0;
            l.windowStart = uint64(block.timestamp);
        }
        if (amount > l.perDay - l.spent) revert NotInstant();
        l.spent += uint128(amount);
        limits[asset] = l;
    }

    function _runAll(Call[] memory calls, bool checkTransfers) internal {
        for (uint256 i; i < calls.length; ++i) {
            Call memory c = calls[i];
            (bool ok, bytes memory ret) = c.to.call{value: c.value}(c.data);
            // a token that answers `false` to transfer has not moved anything
            if (ok && checkTransfers && c.data.length == 68 && ret.length == 32 && !abi.decode(ret, (bool))) ok = false;
            if (!ok) revert CallFailed(i, ret);
        }
    }

    /// @notice Run a queued batch whose delay has passed. Anyone may run it: the authorisation was the signature.
    function execute(bytes calldata data, bytes32 salt) external {
        bytes32 id = opId(data, salt);
        Op memory o = ops[id];
        if (o.eta == 0 || o.epoch != epoch) revert NotQueued();
        if (block.timestamp < o.eta) revert NotReady();
        if (block.timestamp > uint256(o.eta) + GRACE) revert Expired();
        delete ops[id];
        _runAll(abi.decode(data, (Call[])), false); // a failing batch stays queued and can be retried until it expires
        emit Executed(id);
    }

    /// @notice When a queued batch can run (0 if not queued or voided).
    function etaOf(bytes32 id) external view returns (uint256) {
        Op memory o = ops[id];
        return o.epoch == epoch ? o.eta : 0;
    }

    /// @notice How much of an asset can still go out at once today.
    function available(address asset) external view returns (uint256) {
        if (block.timestamp < lockedUntil) return 0;
        Limit memory l = limits[asset];
        if (block.timestamp >= uint256(l.windowStart) + WINDOW) return l.perDay;
        return l.perDay - l.spent;
    }

    function _cancel(bytes32 id) internal returns (bool) {
        if (ops[id].eta == 0) return false;
        delete ops[id];
        emit Cancelled(id);
        return true;
    }

    // ---------------------------------------------------------------- sign-in (ERC-1271)

    /// @notice The EIP-191 hash of a plain-text message, as wallets sign it for "Sign in with Ethereum".
    function personalHash(bytes calldata message) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n", _decimal(message.length), message));
    }

    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return signedHashes[hash] ? ERC1271_MAGIC : bytes4(0xffffffff);
    }

    function _decimal(uint256 v) internal pure returns (bytes memory s) {
        if (v == 0) return "0";
        uint256 len;
        for (uint256 t = v; t != 0; t /= 10) ++len;
        s = new bytes(len);
        while (v != 0) {
            s[--len] = bytes1(uint8(48 + (v % 10)));
            v /= 10;
        }
    }

    // ---------------------------------------------------------------- guardians

    function guardians() external view returns (address[] memory) {
        return _guardians;
    }

    function proposalId(uint8 kind, bytes32 arg) public view returns (bytes32) {
        return keccak256(abi.encode(guardianEpoch, kind, arg));
    }

    /// @notice Back a guardian proposal; it takes effect when `threshold` guardians have backed it.
    function propose(uint8 kind, bytes32 arg) external returns (bool passed) {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        if (kind == 0 || kind > G_RECOVER) revert BadGuardians();
        if (kind == G_RECOVER && (arg == bytes32(0) || arg == pkh)) revert BadNextKey();
        bytes32 p = proposalId(kind, arg);
        if (supported[p][msg.sender]) revert AlreadySupported();
        supported[p][msg.sender] = true;
        uint256 n = ++supportOf[p];
        emit Supported(msg.sender, kind, arg, n);
        if (n < threshold) return false;

        guardianEpoch += 1;
        if (kind == G_CANCEL) {
            _cancel(arg);
        } else if (kind == G_LOCK) {
            lockedUntil = block.timestamp + LOCK_TIME;
            emit Locked(lockedUntil);
        } else {
            uint256 eta = block.timestamp + recoveryDelay;
            recovery = Recovery(arg, uint64(eta));
            emit RecoveryStarted(arg, eta);
        }
        return true;
    }

    /// @notice Finish a recovery whose delay has passed: new words take over, the queue is voided, the lock lifts.
    function finishRecovery() external {
        Recovery memory r = recovery;
        if (r.eta == 0) revert NotQueued();
        if (block.timestamp < r.eta) revert NotReady();
        delete recovery;
        pkh = r.newPkh;
        epoch += 1;
        lockedUntil = 0;
        emit CancelledAll(epoch);
        emit RecoveryFinished(r.newPkh);
    }

    // ---------------------------------------------------------------- settings, only through the queue

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    function setLimit(address asset, uint256 perDay) external onlySelf {
        _setLimit(asset, perDay);
    }

    function setDelay(uint256 d) external onlySelf {
        _setDelay(d);
    }

    function setRecoveryDelay(uint256 d) external onlySelf {
        _setRecoveryDelay(d);
    }

    function setGuardians(address[] calldata g, uint256 t) external onlySelf {
        _setGuardians(g, t);
    }

    /// @notice Approve (or withdraw) any hash as this vault's signature, e.g. an EIP-712 order.
    function approveHash(bytes32 h, bool approved) external onlySelf {
        signedHashes[h] = approved;
        emit HashApproved(h, approved);
    }

    function _setLimit(address asset, uint256 perDay) internal {
        if (asset == address(this) || perDay > type(uint128).max) revert BadLimit();
        Limit storage l = limits[asset];
        l.perDay = uint128(perDay);
        if (l.spent > perDay) l.spent = uint128(perDay);
        emit LimitChanged(asset, perDay);
    }

    function _setDelay(uint256 d) internal {
        if (d < MIN_DELAY || d > MAX_DELAY) revert BadDelay();
        delay = d;
        emit DelayChanged(d);
    }

    function _setRecoveryDelay(uint256 d) internal {
        if (d < MIN_DELAY || d > MAX_DELAY) revert BadDelay();
        recoveryDelay = d;
        emit RecoveryDelayChanged(d);
    }

    function _setGuardians(address[] memory g, uint256 t) internal {
        if (g.length > MAX_GUARDIANS || (g.length == 0 ? t != 0 : (t == 0 || t > g.length))) revert BadGuardians();
        for (uint256 i; i < _guardians.length; ++i) isGuardian[_guardians[i]] = false;
        delete _guardians;
        for (uint256 i; i < g.length; ++i) {
            if (g[i] == address(0) || g[i] == address(this) || isGuardian[g[i]]) revert BadGuardians();
            isGuardian[g[i]] = true;
            _guardians.push(g[i]);
        }
        threshold = t;
        guardianEpoch += 1;
        emit GuardiansChanged(g, t);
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

/// @title Hashward Vault v2 factory
/// @notice Deploys one vault per first key and settings, at an address anyone can compute.
contract HashwardVaultV2Factory {
    /// @notice The ETH cap every vault from this factory enforces.
    uint256 public immutable cap;

    event VaultCreated(address indexed vault, bytes32 indexed pkh0, HashwardVaultV2.Config cfg);

    constructor(uint256 cap_) {
        cap = cap_;
    }

    function create(bytes32 pkh0, HashwardVaultV2.Config calldata cfg) external payable returns (HashwardVaultV2 vault) {
        vault = new HashwardVaultV2{salt: _salt(pkh0, cfg), value: msg.value}(pkh0, cap, cfg);
        emit VaultCreated(address(vault), pkh0, cfg);
    }

    function vaultAddress(bytes32 pkh0, HashwardVaultV2.Config calldata cfg) external view returns (address) {
        bytes32 init = keccak256(abi.encodePacked(type(HashwardVaultV2).creationCode, abi.encode(pkh0, cap, cfg)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), _salt(pkh0, cfg), init)))));
    }

    function _salt(bytes32 pkh0, HashwardVaultV2.Config calldata cfg) internal pure returns (bytes32) {
        return keccak256(abi.encode(pkh0, cfg));
    }
}
