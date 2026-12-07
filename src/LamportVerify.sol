// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Lamport one-time signature check over keccak256
/// @dev Identical to HashwardVault.verify. Key: sk[i][b], pub[i][b] = keccak256(sk[i][b]);
///      commitment = keccak256(pub[0][0] ‖ pub[0][1] ‖ … ‖ pub[255][1]). A signature of m reveals, for each
///      bit i (most significant first), sk[i][m_i] and pub[i][1 - m_i]; the check rebuilds all 512 public
///      hashes and compares the commitment. Security rests only on keccak256 being one-way.
library LamportVerify {
    function verify(bytes32 m, bytes32[2][256] calldata sig, bytes32 commitment) internal pure returns (bool) {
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
