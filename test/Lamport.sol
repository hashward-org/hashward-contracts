// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Test-side Lamport keys, derived exactly as the browser derives them:
/// sk(n, i, b) = keccak256(seed ‖ uint32 n ‖ uint16 i ‖ uint8 b)
library Lamport {
    function sk(bytes32 seed, uint32 n, uint16 i, uint8 b) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(seed, n, i, b));
    }

    function pkh(bytes32 seed, uint32 n) internal pure returns (bytes32) {
        bytes32[512] memory pubs;
        for (uint16 i; i < 256; ++i) {
            pubs[2 * i] = keccak256(abi.encodePacked(sk(seed, n, i, 0)));
            pubs[2 * i + 1] = keccak256(abi.encodePacked(sk(seed, n, i, 1)));
        }
        return keccak256(abi.encodePacked(pubs));
    }

    function sign(bytes32 seed, uint32 n, bytes32 m) internal pure returns (bytes32[2][256] memory sig) {
        uint256 bits = uint256(m);
        for (uint16 i; i < 256; ++i) {
            uint8 b = uint8((bits >> (255 - i)) & 1);
            sig[i][0] = sk(seed, n, i, b);
            sig[i][1] = keccak256(abi.encodePacked(sk(seed, n, i, 1 - b)));
        }
    }
}
