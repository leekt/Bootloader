// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {Memory} from "@openzeppelin/contracts/utils/Memory.sol";
import {RLP} from "@openzeppelin/contracts/utils/RLP.sol";

/// @notice A generic reading of EIP-8141 at ethereum/EIPs@7dbd3287 ("Signature Hash" and "Transaction Hash").
/// It takes any typed frame transaction, so it can be checked against the EIP's own vectors and then applied
/// to the transaction this fixture builds. It does not validate the transaction or any proof.
library Eip8141Hash {
    using RLP for RLP.Encoder;

    uint8 internal constant FRAME_TX_TYPE = 0x06;
    uint256 internal constant PROOF = 3;

    error NotFrameTx();

    struct Hashes {
        bytes32 sigHash;
        bytes32[] proofDigests;
        bytes32 witnessHash;
        bytes32 txHash;
    }

    /// @dev compute_sig_hash elides each proof to [claim, len(proof)]. compute_tx_hash binds the ordered digests.
    function fromRaw(bytes memory raw) internal pure returns (Hashes memory out) {
        require(raw.length > 1 && uint8(raw[0]) == FRAME_TX_TYPE, NotFrameTx());
        Memory.Slice[] memory fields = RLP.decodeList(Bytes.slice(raw, 1));
        // [chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes]
        require(fields.length == 7, NotFrameTx());
        Memory.Slice[] memory frames = RLP.readList(fields[4]);

        uint256 proofs;
        for (uint256 i; i < frames.length; ++i) {
            if (RLP.readUint256(RLP.readList(frames[i])[0]) == PROOF) ++proofs;
        }
        out.proofDigests = new bytes32[](proofs);

        bytes memory encodedFrames;
        uint256 k;
        for (uint256 i; i < frames.length; ++i) {
            // [mode, flags, target, limits, value, data]
            Memory.Slice[] memory items = RLP.readList(frames[i]);
            require(items.length == 6, NotFrameTx());
            if (RLP.readUint256(items[0]) != PROOF) {
                encodedFrames = bytes.concat(encodedFrames, Memory.toBytes(frames[i]));
                continue;
            }
            bytes memory data = RLP.readBytes(items[5]);
            require(data.length >= 64, NotFrameTx());
            bytes memory proof = Bytes.slice(data, 64);
            out.proofDigests[k++] = keccak256(proof);
            bytes memory head;
            for (uint256 j; j < 5; ++j) {
                head = bytes.concat(head, Memory.toBytes(items[j]));
            }
            bytes memory elided = RLP.encoder().push(Bytes.slice(data, 0, 64)).push(proof.length).encode();
            encodedFrames = bytes.concat(encodedFrames, _list(bytes.concat(head, elided)));
        }

        bytes memory body;
        for (uint256 i; i < 7; ++i) {
            body = bytes.concat(body, i == 4 ? _list(encodedFrames) : Memory.toBytes(fields[i]));
        }
        out.sigHash = keccak256(bytes.concat(bytes1(FRAME_TX_TYPE), _list(body)));
        out.witnessHash = keccak256(abi.encodePacked(out.proofDigests));
        out.txHash = txHash(out.sigHash, out.proofDigests);
    }

    /// @dev keccak(0x06 || rlp([sig_hash, witness_hash])). Both items are 32-byte strings.
    function txHash(bytes32 sigHash, bytes32[] memory proofDigests) internal pure returns (bytes32) {
        bytes32 witnessHash = keccak256(abi.encodePacked(proofDigests));
        return keccak256(abi.encodePacked(bytes1(FRAME_TX_TYPE), hex"f842a0", sigHash, hex"a0", witnessHash));
    }

    function _list(bytes memory payload) private pure returns (bytes memory) {
        uint256 n = payload.length;
        if (n <= 55) return bytes.concat(bytes1(uint8(0xc0 + n)), payload);
        uint256 width = Math.log256(n) + 1;
        bytes memory len = new bytes(width);
        for (uint256 i; i < width; ++i) {
            len[width - 1 - i] = bytes1(uint8(n >> (8 * i)));
        }
        return bytes.concat(bytes1(uint8(0xf7 + width)), len, payload);
    }
}
