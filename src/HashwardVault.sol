// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Hashward Vault
/// @notice A vault owned by a Lamport one-time key: a hash-based signature that a quantum computer
///         running Shor's algorithm cannot forge. Every action is authorised by a fresh one-time
///         signature that also commits to the next key, so no key is ever used twice.
/// @dev    Key: sk[i][b] (i = 0..255, b = 0..1), pub[i][b] = keccak256(sk[i][b]).
///         Commitment: pkh = keccak256(pub[0][0] ‖ pub[0][1] ‖ … ‖ pub[255][0] ‖ pub[255][1]).
///         Signature over a 256-bit digest m: for each bit i (most significant first) reveal
///         sk[i][m_i] and pub[i][1 - m_i]; the vault rebuilds every pub and checks the commitment.
///         Whoever submits the transaction only pays gas: an ECDSA key can never move vault funds.
contract HashwardVault {
    bytes32 public constant DOMAIN = keccak256("HASHWARD_VAULT_V1");

    /// @notice Commitment to the current one-time public key.
    bytes32 public pkh;
    /// @notice How many keys have been used; part of every signed digest.
    uint256 public nonce;
    /// @notice Most ETH this vault may hold (an unaudited contract: deposits are capped).
    uint256 public immutable cap;

    event Deposited(address indexed from, uint256 amount, uint256 balance);
    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bool success, bytes32 nextPkh);

    error OverCap(uint256 balance, uint256 cap);
    error BadSignature();
    error BadNextKey();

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

    /// @notice The digest the current key must sign to run (to, value, data) and rotate to nextPkh.
    function digest(address to, uint256 value, bytes calldata data, bytes32 nextPkh) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, block.chainid, address(this), nonce, to, value, keccak256(data), nextPkh));
    }

    /// @notice Run one call authorised by the current one-time key, then rotate to nextPkh.
    /// @dev The key is spent even when the inner call fails, so a signature that reached the chain is
    ///      never valid again. A failed call is reported in the event, not reverted.
    function execute(address to, uint256 value, bytes calldata data, bytes32 nextPkh, bytes32[2][256] calldata sig)
        external
        returns (bool success, bytes memory ret)
    {
        if (nextPkh == bytes32(0) || nextPkh == pkh) revert BadNextKey();
        bytes32 m = digest(to, value, data, nextPkh);
        if (!verify(m, sig, pkh)) revert BadSignature();

        uint256 used = nonce;
        pkh = nextPkh;
        nonce = used + 1;

        (success, ret) = to.call{value: value}(data);
        emit Executed(used, to, value, success, nextPkh);
    }

    /// @notice Check a Lamport signature of m against a key commitment.
    function verify(bytes32 m, bytes32[2][256] calldata sig, bytes32 commitment) public pure returns (bool) {
        bytes32[512] memory pubs;
        uint256 bits = uint256(m);
        for (uint256 i; i < 256; ++i) {
            bytes32 revealed = keccak256(abi.encodePacked(sig[i][0]));
            if ((bits >> (255 - i)) & 1 == 0) {
                pubs[2 * i] = revealed;
                pubs[2 * i + 1] = sig[i][1];
            } else {
                pubs[2 * i] = sig[i][1];
                pubs[2 * i + 1] = revealed;
            }
        }
        return keccak256(abi.encodePacked(pubs)) == commitment;
    }
}

/// @title Hashward Vault factory
/// @notice Deploys one vault per first key commitment, at an address anyone can compute.
contract HashwardVaultFactory {
    /// @notice The ETH cap every vault from this factory enforces.
    uint256 public immutable cap;

    event VaultCreated(address indexed vault, bytes32 indexed pkh0);

    constructor(uint256 cap_) {
        cap = cap_;
    }

    function create(bytes32 pkh0) external payable returns (HashwardVault vault) {
        vault = new HashwardVault{salt: pkh0, value: msg.value}(pkh0, cap);
        emit VaultCreated(address(vault), pkh0);
    }

    function vaultAddress(bytes32 pkh0) external view returns (address) {
        bytes32 h = keccak256(
            abi.encodePacked(
                bytes1(0xff), address(this), pkh0, keccak256(abi.encodePacked(type(HashwardVault).creationCode, abi.encode(pkh0, cap)))
            )
        );
        return address(uint160(uint256(h)));
    }
}
