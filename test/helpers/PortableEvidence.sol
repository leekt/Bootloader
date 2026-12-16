// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../../src/auth/Signer.sol";

/// @notice Account state the fixture reads from the source chain. `nonce` is the source-local updateNonce,
/// which also counts local transport changes.
struct SourceState {
    address implementation;
    uint256 nonce;
    Signer[] signers;
}

/// @notice One committed source operation that changed the signer list, the implementation or both.
/// @dev The fixture creates a record only after it has checked that the operation committed on the source
/// chain. `originalDigest` is the digest the source account itself verified. No record ever carries a
/// detached digest, a destination nonce or a proposed portable sequence.
struct SourceRecord {
    uint256 chainId;
    address account;
    uint256 height;
    bytes32 originalDigest;
    SourceState prior;
    SourceState result;
}

/// @notice A claimed finalized home state. The mock below stands in for storage and account proofs.
struct HomeStateProof {
    uint256 homeChainId;
    address homeAccount;
    uint256 blockNumber;
    uint256 timestamp;
    Signer[] signers;
    uint256 homeUpdateNonce;
    bool includeImplementation;
    address homeImplementation;
    bytes32 homeImplementationCodeHash;
}

library Transition {
    /// @dev The portable configuration: everything a portable change can touch, and nothing local.
    function config(address implementation, Signer[] memory signers) internal pure returns (bytes32) {
        return keccak256(abi.encode(implementation, signers));
    }

    /// @dev The portable state: configuration plus the portable sequence.
    function state(address implementation, uint256 seq, Signer[] memory signers) internal pure returns (bytes32) {
        return keccak256(abi.encode(implementation, seq, signers));
    }
}

/// @notice SIMULATED finalized source-execution evidence. Nothing here verifies consensus.
/// @dev What the mock stands for, per record keyed by (chainId, account, originalDigest):
///  - Receipt-level evidence (simulated): the operation that verified `originalDigest` committed at `height`.
///  - State-level evidence (simulated): the account's signer list, implementation and nonce immediately before
///    and after that operation. `rotate` and `migrate` are derived here from those two states, never supplied.
///  - Index attestation (an ADDITIONAL, separately labeled assumption): `batches` and `changes` count every
///    portable batch and change on the source account up to and including this one. The mock checks that
///    consecutive records chain (the prior configuration equals the last result) and that each nonce gap is
///    not a portable change, but completeness of the stream is supplied by the publisher, not proven.
/// Only the publisher (the test fixture, reading the source chain) can add records. The importer never
/// registers anything, and no detached digest is ever recorded.
contract MockExecutionProofVerifier {
    struct Evidence {
        bytes32 postAuthority;
        bytes32 priorConfig;
        bytes32 resultConfig;
        bool rotate;
        bool migrate;
        uint256 batches;
        uint256 changes;
    }

    struct Head {
        uint256 height;
        uint256 nonce;
        uint256 batches;
        uint256 changes;
        bytes32 config;
    }

    address private immutable PUBLISHER = msg.sender;
    mapping(bytes32 => Head) private heads;
    mapping(bytes32 => Evidence) private records;

    error InvalidObservation();

    function observe(SourceRecord calldata r) external {
        require(msg.sender == PUBLISHER && r.originalDigest != 0, InvalidObservation());
        Evidence storage e = records[keccak256(abi.encode(r.chainId, r.account, r.originalDigest))];
        require(e.postAuthority == 0, InvalidObservation());
        Head storage head = heads[keccak256(abi.encode(r.chainId, r.account))];
        bytes32 prior = Transition.config(r.prior.implementation, r.prior.signers);
        require(r.height > head.height, InvalidObservation());
        if (head.batches == 0) {
            // Genesis: the counterfactual Bootloader state that the CREATE2 address commits to.
            require(r.prior.nonce == 0, InvalidObservation());
        } else {
            require(prior == head.config && r.prior.nonce >= head.nonce, InvalidObservation());
        }
        bool rotate = keccak256(abi.encode(r.prior.signers)) != keccak256(abi.encode(r.result.signers));
        bool migrate = r.prior.implementation != r.result.implementation;
        uint256 n = (rotate ? 1 : 0) + (migrate ? 1 : 0);
        // A batch that also changed a local transport would advance the nonce further. Reject it.
        require(n != 0 && r.result.nonce == r.prior.nonce + n, InvalidObservation());

        e.postAuthority = keccak256(abi.encode(r.result.implementation, r.result.nonce, r.result.signers));
        e.priorConfig = prior;
        e.resultConfig = Transition.config(r.result.implementation, r.result.signers);
        e.rotate = rotate;
        e.migrate = migrate;
        e.batches = ++head.batches;
        e.changes = (head.changes += n);
        head.height = r.height;
        head.nonce = r.result.nonce;
        head.config = e.resultConfig;
    }

    function lookup(uint256 chainId, address account, bytes32 digest) external view returns (Evidence memory) {
        return records[keccak256(abi.encode(chainId, account, digest))];
    }
}

/// @notice SIMULATED finalized home-chain state. It stands for a storage proof of the ERC-7201 signer namespace
/// (ordered list and updateNonce), a storage proof of the ERC-1967 slot and an account proof of the
/// implementation's code hash, all at one finalized height. Only the publisher adds snapshots.
contract MockStateProofVerifier {
    struct Snapshot {
        bool finalized;
        uint256 timestamp;
        bytes32 signerStorage;
        bytes32 implementation;
    }

    address private immutable PUBLISHER = msg.sender;
    mapping(bytes32 => Snapshot) private snapshots;
    mapping(bytes32 => uint256) private latest;

    error InvalidObservation();

    function observe(
        uint256 chainId,
        address account,
        uint256 height,
        uint256 timestamp,
        bool finalized,
        SourceState calldata s,
        bytes32 codeHash
    ) external {
        require(msg.sender == PUBLISHER, InvalidObservation());
        bytes32 home = keccak256(abi.encode(chainId, account));
        bytes32 id = keccak256(abi.encode(home, height));
        require(snapshots[id].timestamp == 0 && timestamp != 0, InvalidObservation());
        snapshots[id] = Snapshot(
            finalized,
            timestamp,
            keccak256(abi.encode(s.signers, s.nonce)),
            keccak256(abi.encode(s.implementation, codeHash))
        );
        if (finalized && height > latest[home]) latest[home] = height;
    }

    function lookup(uint256 chainId, address account, uint256 height)
        external
        view
        returns (Snapshot memory snapshot, uint256 latestFinalized)
    {
        bytes32 home = keccak256(abi.encode(chainId, account));
        return (snapshots[keccak256(abi.encode(home, height))], latest[home]);
    }
}
