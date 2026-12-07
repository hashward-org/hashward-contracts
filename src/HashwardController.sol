// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LamportVerify} from "./LamportVerify.sol";

/// @title Hashward Controller
/// @notice Holds owner or admin rights over other contracts and answers only to Lamport one-time keys.
///         Every privileged call is signed with a fresh one-time key, then waits in public for `delay`
///         before anyone may run it. Cancelling is immediate. A second, separately kept Lamport key (the
///         backup) can replace a lost main key after `recoveryDelay`, and the main key can veto that.
/// @dev    No ECDSA key has any authority here: whoever relays a transaction only pays gas.
///         A signature that reaches the chain always spends its key, even when the action it asks for
///         turns out to be a no-op, so a revealed one-time key is never valid twice.
contract HashwardController {
    bytes32 public constant DOMAIN = keccak256("HASHWARD_CONTROLLER_V1");

    uint8 public constant SCHEDULE = 1;
    uint8 public constant CANCEL = 2;
    uint8 public constant CANCEL_ALL = 3;
    uint8 public constant CANCEL_RECOVERY = 4;
    uint8 public constant RECOVER = 5;

    uint256 public constant MIN_DELAY = 1 hours;
    uint256 public constant MAX_DELAY = 30 days;
    /// @notice A matured call must run within this window or it expires.
    uint256 public constant GRACE = 14 days;

    /// @notice Commitment to the main one-time key, and how many main keys have been used.
    bytes32 public pkh;
    uint256 public nonce;
    /// @notice Commitment to the backup one-time key, and how many backup keys have been used.
    bytes32 public backupPkh;
    uint256 public backupNonce;

    uint256 public delay;
    uint256 public recoveryDelay;
    /// @notice Bumped by CANCEL_ALL and by a finished recovery: every call queued in an older epoch is void.
    uint256 public epoch;

    struct Op {
        uint64 eta;
        uint64 epoch;
    }

    mapping(bytes32 => Op) public ops;

    struct Recovery {
        bytes32 newPkh;
        uint64 eta;
    }

    Recovery public recovery;

    event Acted(uint256 indexed nonce, uint8 indexed action, bool ok, bytes32 nextPkh);
    event Scheduled(bytes32 indexed id, address indexed target, uint256 value, bytes data, bytes32 salt, uint256 eta);
    event Cancelled(bytes32 indexed id);
    event CancelledAll(uint256 epoch);
    event Executed(bytes32 indexed id, address indexed target, uint256 value, bytes data);
    event RecoveryStarted(bytes32 newPkh, uint256 eta, uint256 backupNonce);
    event RecoveryCancelled();
    event RecoveryFinished(bytes32 newPkh);
    event DelayChanged(uint256 delay);
    event RecoveryDelayChanged(uint256 recoveryDelay);
    event BackupChanged(bytes32 backupPkh);

    error BadSignature();
    error BadNextKey();
    error BadDelay();
    error NotReady();
    error Expired();
    error NotQueued();
    error OnlySelf();
    error CallFailed(bytes ret);

    constructor(bytes32 pkh0, bytes32 backupPkh0, uint256 delay_, uint256 recoveryDelay_) {
        if (pkh0 == bytes32(0) || backupPkh0 == bytes32(0) || pkh0 == backupPkh0) revert BadNextKey();
        if (delay_ < MIN_DELAY || delay_ > MAX_DELAY || recoveryDelay_ < MIN_DELAY || recoveryDelay_ > MAX_DELAY) revert BadDelay();
        pkh = pkh0;
        backupPkh = backupPkh0;
        delay = delay_;
        recoveryDelay = recoveryDelay_;
    }

    receive() external payable {}

    // ---------------------------------------------------------------- main key

    /// @notice The id of a call: what runs, not when.
    function opId(address target, uint256 value, bytes calldata data, bytes32 salt) public pure returns (bytes32) {
        return keccak256(abi.encode(target, value, keccak256(data), salt));
    }

    /// @notice The digest the current main key signs for an action.
    /// @dev `arg` is the salt for SCHEDULE and the call id for CANCEL; unused otherwise.
    function digest(uint8 action, address target, uint256 value, bytes calldata data, bytes32 arg, bytes32 nextPkh)
        public
        view
        returns (bytes32)
    {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), nonce, action, target, value, keccak256(data), arg, nextPkh));
    }

    /// @notice Run one main-key action and rotate to nextPkh. Anyone may relay it.
    function act(uint8 action, address target, uint256 value, bytes calldata data, bytes32 arg, bytes32 nextPkh, bytes32[2][256] calldata sig)
        external
        returns (bool ok)
    {
        if (nextPkh == bytes32(0) || nextPkh == pkh || nextPkh == backupPkh) revert BadNextKey();
        if (!LamportVerify.verify(digest(action, target, value, data, arg, nextPkh), sig, pkh)) revert BadSignature();

        uint256 used = nonce;
        pkh = nextPkh;
        nonce = used + 1;

        // from here the key is spent: an action that can't apply is reported, never reverted
        if (action == SCHEDULE) {
            bytes32 id = opId(target, value, data, arg);
            Op memory o = ops[id];
            if (o.eta == 0 || o.epoch != epoch) {
                uint256 eta = block.timestamp + delay;
                ops[id] = Op(uint64(eta), uint64(epoch));
                emit Scheduled(id, target, value, data, arg, eta);
                ok = true;
            }
        } else if (action == CANCEL) {
            if (ops[arg].eta != 0) {
                delete ops[arg];
                emit Cancelled(arg);
                ok = true;
            }
        } else if (action == CANCEL_ALL) {
            epoch += 1;
            emit CancelledAll(epoch);
            ok = true;
        } else if (action == CANCEL_RECOVERY) {
            if (recovery.eta != 0) {
                delete recovery;
                emit RecoveryCancelled();
                ok = true;
            }
        }
        emit Acted(used, action, ok, nextPkh);
    }

    /// @notice Run a call whose delay has passed. Anyone may run it: the authorisation was the signed schedule.
    function execute(address target, uint256 value, bytes calldata data, bytes32 salt) external payable returns (bytes memory ret) {
        bytes32 id = opId(target, value, data, salt);
        Op memory o = ops[id];
        if (o.eta == 0 || o.epoch != epoch) revert NotQueued();
        if (block.timestamp < o.eta) revert NotReady();
        if (block.timestamp > uint256(o.eta) + GRACE) revert Expired();
        delete ops[id];
        bool success;
        (success, ret) = target.call{value: value}(data);
        if (!success) revert CallFailed(ret); // the call stays queued and can be retried until it expires
        emit Executed(id, target, value, data);
    }

    /// @notice Whether a call is queued, and when it can run (0 if not queued or voided).
    function etaOf(bytes32 id) external view returns (uint256) {
        Op memory o = ops[id];
        return o.epoch == epoch ? o.eta : 0;
    }

    // ---------------------------------------------------------------- backup key

    function backupDigest(bytes32 newPkh, bytes32 nextBackupPkh) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), backupNonce, RECOVER, newPkh, nextBackupPkh));
    }

    /// @notice Start replacing the main key with newPkh, signed by the backup key. Lands after recoveryDelay
    ///         unless the main key cancels it first.
    function startRecovery(bytes32 newPkh, bytes32 nextBackupPkh, bytes32[2][256] calldata sig) external {
        if (newPkh == bytes32(0) || nextBackupPkh == bytes32(0) || nextBackupPkh == backupPkh || newPkh == nextBackupPkh) revert BadNextKey();
        if (!LamportVerify.verify(backupDigest(newPkh, nextBackupPkh), sig, backupPkh)) revert BadSignature();
        uint256 used = backupNonce;
        backupPkh = nextBackupPkh;
        backupNonce = used + 1;
        uint256 eta = block.timestamp + recoveryDelay;
        recovery = Recovery(newPkh, uint64(eta));
        emit RecoveryStarted(newPkh, eta, used);
    }

    /// @notice Finish a recovery whose delay has passed. Voids every queued call.
    function finishRecovery() external {
        Recovery memory r = recovery;
        if (r.eta == 0) revert NotQueued();
        if (block.timestamp < r.eta) revert NotReady();
        delete recovery;
        pkh = r.newPkh;
        epoch += 1;
        emit CancelledAll(epoch);
        emit RecoveryFinished(r.newPkh);
    }

    // ---------------------------------------------------------------- settings, only through the timelock

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    function setDelay(uint256 d) external onlySelf {
        if (d < MIN_DELAY || d > MAX_DELAY) revert BadDelay();
        delay = d;
        emit DelayChanged(d);
    }

    function setRecoveryDelay(uint256 d) external onlySelf {
        if (d < MIN_DELAY || d > MAX_DELAY) revert BadDelay();
        recoveryDelay = d;
        emit RecoveryDelayChanged(d);
    }

    function setBackup(bytes32 newBackupPkh) external onlySelf {
        if (newBackupPkh == bytes32(0) || newBackupPkh == pkh) revert BadNextKey();
        backupPkh = newBackupPkh;
        emit BackupChanged(newBackupPkh);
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

/// @title Hashward Controller factory
/// @notice Deploys one controller per pair of first key commitments, at an address anyone can compute.
contract HashwardControllerFactory {
    event ControllerCreated(address indexed controller, bytes32 indexed pkh0, bytes32 backupPkh0, uint256 delay, uint256 recoveryDelay);

    function create(bytes32 pkh0, bytes32 backupPkh0, uint256 delay, uint256 recoveryDelay) external returns (HashwardController c) {
        c = new HashwardController{salt: keccak256(abi.encode(pkh0, backupPkh0))}(pkh0, backupPkh0, delay, recoveryDelay);
        emit ControllerCreated(address(c), pkh0, backupPkh0, delay, recoveryDelay);
    }

    function controllerAddress(bytes32 pkh0, bytes32 backupPkh0, uint256 delay, uint256 recoveryDelay) external view returns (address) {
        bytes32 h = keccak256(
            abi.encodePacked(
                bytes1(0xff),
                address(this),
                keccak256(abi.encode(pkh0, backupPkh0)),
                keccak256(abi.encodePacked(type(HashwardController).creationCode, abi.encode(pkh0, backupPkh0, delay, recoveryDelay)))
            )
        );
        return address(uint160(uint256(h)));
    }
}
