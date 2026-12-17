// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {KEY_PROOF_TYPEHASH, SIGNER_STORAGE} from "../Constants.sol";
import {KeyConfig} from "./KeyConfig.sol";
import {Signer, SignerLib} from "./Signer.sol";

/// @dev Shared signing state and an atomic, destination-independent ERC-1967 switch.
abstract contract AccountAuth is KeyConfig {
    address internal immutable SELF = address(this);
    error AlreadyInitialized();
    error InvalidImplementation();
    error InvalidProof(uint256 index);
    error InvalidProofCount(uint256 expected, uint256 actual);

    event SignerUpdated(uint256 indexed nonce, bytes32 indexed signerHash);

    /// @notice Check the proposed list directly on the implementation, without reading a proxy.
    function checkSigners(Signer[] calldata proposed) external view virtual returns (bytes32) {
        require(address(this) == SELF, InvalidImplementation());
        SignerLib.check(proposed);
        return SIGNER_STORAGE;
    }

    function _implementation() internal view virtual returns (address) {
        return ERC1967Utils.getImplementation();
    }

    function _authorityHash(Signer[] memory current) internal view returns (bytes32) {
        return keccak256(abi.encode(_implementation(), updateNonce(), current));
    }

    function _keyProofAt(bytes32 state, bytes32 nextSigners, uint256 index) internal view returns (bytes32) {
        return _typed(keccak256(abi.encode(KEY_PROOF_TYPEHASH, state, nextSigners, index)));
    }

    /// @dev All possession proofs bind the same pre-rotation authority and new ordered list.
    /// A retained pair, even at a new position, needs an empty proof.
    function _replace(Signer[] calldata next, bytes[] calldata proofs) internal {
        SignerLib.check(next);
        require(proofs.length == next.length, InvalidProofCount(next.length, proofs.length));
        Signer[] memory current = _signers();
        bytes32 state = _authorityHash(current);
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            bytes calldata proof = proofs[i];
            if (_retained(current, next[i])) {
                require(proof.length == 0, InvalidProof(i));
            } else {
                require(
                    proof.length != 0 && SignerLib.verify(next[i], _keyProofAt(state, nextHash, i), proof),
                    InvalidProof(i)
                );
            }
        }
        _setSigners(next);
        emit SignerUpdated(++_layout().updateNonce, nextHash);
    }

    function _retained(Signer[] memory current, Signer calldata proposed) private pure returns (bool) {
        bytes32 keyHash = keccak256(proposed.key);
        for (uint256 i; i < current.length; ++i) {
            if (current[i].verifier == proposed.verifier && keccak256(current[i].key) == keyHash) return true;
        }
        return false;
    }

    /// @dev Setup sees the new implementation and the proxy as its caller. An initializer
    /// must revert on failure. Its ABI and authorization policy belong to the destination.
    function _installImplementation(address next, bytes memory initData) internal returns (uint256 nonce) {
        require(
            ERC1967Utils.getImplementation() == SELF && next != SELF && next != address(this), InvalidImplementation()
        );
        require(
            next.code.length != 0 && !(next.code.length == 23 && bytes3(next.code) == 0xef0100), InvalidImplementation()
        );

        // A paired rotation has already installed the policy the destination must accept.
        Signer[] memory current = _layout().signers;
        (bool ok, bytes32 slot,) =
            LowLevelCall.staticcallReturn64Bytes(next, abi.encodeCall(this.checkSigners, current));
        require(ok && LowLevelCall.returnDataSize() == 32 && slot == SIGNER_STORAGE, InvalidImplementation());

        nonce = ++_layout().updateNonce;
        ERC1967Utils.upgradeToAndCall(next, "");
        if (initData.length != 0) Address.functionCall(address(this), initData);
        require(
            ERC1967Utils.getImplementation() == next && updateNonce() == nonce
                && keccak256(abi.encode(_layout().signers)) == keccak256(abi.encode(current)),
            InvalidImplementation()
        );
    }
}
