// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import {RLP} from "@openzeppelin/contracts/utils/RLP.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {
    DOMAIN_TYPEHASH,
    EIP712_PREFIX,
    EXECUTE_TYPEHASH,
    KEY_PROOF_TYPEHASH,
    NAME_HASH,
    SIGNER_STORAGE,
    VERSION_HASH
} from "../../src/Constants.sol";
import {
    ACTIVATION_SLOT,
    FrameConstants,
    INVALID_SIGNATURE,
    UPDATE_VERSION,
    VALIDATION_TYPEHASH
} from "../../src/examples/ExampleConstants.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {AccountAuth} from "../../src/auth/AccountAuth.sol";
import {KeyConfig} from "../../src/auth/KeyConfig.sol";
import {Signer, SignerLib} from "../../src/auth/Signer.sol";
import {AccountModular} from "../../src/examples/AccountModular.sol";
import {AccountUpdates} from "../../src/examples/AccountUpdates.sol";
import {IAccountSigner} from "../../src/examples/IAccountSigner.sol";
import {TransportFrames} from "../../src/examples/transports/frames/TransportFrames.sol";

/// @notice Deterministic payment receiver used to verify source payment execution vs zero destination replay.
contract PaymentBox {
    uint256 public payments;
    uint256 public totalReceived;
    address public lastPayer;

    event PaymentReceived(address indexed payer, uint256 amount, uint256 count);

    function pay() external payable {
        require(msg.value > 0, "zero payment");
        ++payments;
        totalReceived += msg.value;
        lastPayer = msg.sender;
        emit PaymentReceived(msg.sender, msg.value, payments);
    }
}

/// @notice ERC-7913 verifier that never authorizes any digest. Used to test the nonempty initial signer rule.
contract NoAuthorityVerifier is IERC7913SignatureVerifier {
    function verify(bytes calldata, bytes32, bytes calldata) external pure returns (bytes4) {
        return INVALID_SIGNATURE;
    }
}

/// @notice MOCKED finalized source-chain execution proof verifier.
/// @dev Proof verification costs (consensus/light-client/bridge/receipt inclusion) are mocked and excluded from gas.
contract MockExecutionProofVerifier {
    mapping(bytes32 => bool) private _finalized;

    function recordFinalized(uint256 sourceChainId, address account, bytes32 stepDigest, bytes32 postAuthorityHash)
        external
    {
        _finalized[keccak256(abi.encode(sourceChainId, account, stepDigest, postAuthorityHash))] = true;
    }

    function isFinalized(uint256 sourceChainId, address account, bytes32 stepDigest, bytes32 postAuthorityHash)
        external
        view
        returns (bool)
    {
        return _finalized[keccak256(abi.encode(sourceChainId, account, stepDigest, postAuthorityHash))];
    }
}

/// @notice MOCKED finalized home-chain storage proof verifier for ERC-7201 SIGNER_STORAGE and ERC-1967 implementation.
/// @dev Real MPT/Verkle storage proof and L1/L2 finality verification costs are mocked and excluded from prototype gas.
contract MockStateProofVerifier {
    struct HomeSnapshot {
        bool finalized;
        uint256 timestamp;
        bytes32 signersHash;
        uint256 updateNonce;
        address implementation;
        bytes32 implementationCodeHash;
    }

    mapping(bytes32 => HomeSnapshot) private _snapshots;

    function recordHomeSnapshot(
        uint256 homeChainId,
        address homeAccount,
        uint256 blockNumber,
        uint256 timestamp,
        bool finalized,
        Signer[] calldata signers,
        uint256 updateNonce,
        address implementation,
        bytes32 implementationCodeHash
    ) external {
        bytes32 id = keccak256(abi.encode(homeChainId, homeAccount, blockNumber));
        _snapshots[id] = HomeSnapshot({
            finalized: finalized,
            timestamp: timestamp,
            signersHash: keccak256(abi.encode(signers)),
            updateNonce: updateNonce,
            implementation: implementation,
            implementationCodeHash: implementationCodeHash
        });
    }

    function verifySignerStorage(
        uint256 homeChainId,
        address homeAccount,
        uint256 blockNumber,
        Signer[] calldata signers,
        uint256 updateNonce
    ) external view returns (bool ok, bool finalized, uint256 timestamp) {
        HomeSnapshot memory snap = _snapshots[keccak256(abi.encode(homeChainId, homeAccount, blockNumber))];
        ok = snap.timestamp != 0 && snap.signersHash == keccak256(abi.encode(signers))
            && snap.updateNonce == updateNonce;
        return (ok, snap.finalized, snap.timestamp);
    }

    function verifyImplementationSlot(
        uint256 homeChainId,
        address homeAccount,
        uint256 blockNumber,
        address implementation,
        bytes32 implementationCodeHash
    ) external view returns (bool ok, bool finalized, uint256 timestamp) {
        HomeSnapshot memory snap = _snapshots[keccak256(abi.encode(homeChainId, homeAccount, blockNumber))];
        ok = snap.timestamp != 0 && snap.implementation == implementation
            && snap.implementationCodeHash == implementationCodeHash;
        return (ok, snap.finalized, snap.timestamp);
    }
}

/// @notice Shared types and canonical source/portable digest recomputation for all three recovery approaches.
library PortableDigestLib {
    using RLP for RLP.Encoder;

    bytes4 internal constant OPT_IN_MAGIC = bytes4("PORT");
    bytes32 internal constant ANY_CHAIN_SCOPE = keccak256("PORTABLE_ANY_CHAIN");
    // Prototype-only ERC-7201 slot for portable sequence and home-chain sync metadata.
    // keccak256(abi.encode(uint256(keccak256("bootloader.prototype.PortableRecovery")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant RECOVERY_SLOT = 0x4c17a9c18a391b99d43479cc44a428b69103f17a368a4d2c7c0d29c64a852600;

    // EntryPoint v0.9 EIP-712 domain and PackedUserOperation typehash.
    bytes32 internal constant EP_NAME_HASH = keccak256("ERC4337");
    bytes32 internal constant EP_VERSION_HASH = keccak256("1");
    bytes32 internal constant PACKED_USEROP_TYPEHASH = keccak256(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    );

    // Approach 2: Transport- and chain-independent portable update EIP-712 constants.
    bytes32 internal constant PORTABLE_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,address verifyingContract)");
    bytes32 internal constant PORTABLE_NAME_HASH = keccak256("BootloaderPortable");
    bytes32 internal constant PORTABLE_VERSION_HASH = keccak256("1");
    bytes32 internal constant PORTABLE_UPDATE_TYPEHASH = keccak256(
        "PortableUpdate(address account,bytes32 priorState,uint256 portableSeq,bytes32 chainScope,uint256 sourceChainId,bytes32 changesHash)"
    );
    bytes32 internal constant PORTABLE_ACCEPT_KEY_TYPEHASH = keccak256(
        "PortableAcceptKey(address account,bytes32 priorState,uint256 portableSeq,bytes32 chainScope,bytes32 nextSigners,uint256 index)"
    );

    uint256 internal constant FRAME_DEFAULT = 0;
    uint256 internal constant FRAME_VERIFY = 1;
    uint256 internal constant FRAME_PROOF = 3;
    uint256 internal constant FRAME_APPROVE_BOTH = 3;

    enum OriginalStepKind {
        BOOTLOADER_FIRST_USE,
        FRAMES_TX,
        USEROP_VALIDATION_UPDATE
    }

    struct BootloaderPayload {
        address route;
        bytes[] calls;
    }

    struct FramePayload {
        uint64 nonce;
        bytes deploy;
        address adapterFrames;
        bytes verifyCalldata;
        bytes action;
        bytes32 key;
        bytes proof;
    }

    struct UserOpPayload {
        address entryPoint;
        PackedUserOperation op;
    }

    struct OriginalSigningContext {
        uint256 sourceChainId;
        address verifyingContract;
        address priorImplementation;
        uint256 priorUpdateNonce;
        Signer[] priorSigners;
        uint256[] allowedChainIds;
    }

    struct OriginalStep {
        OriginalStepKind kind;
        bytes32 claimedHash;
        bytes originalPayload;
        OriginalSigningContext context;
        bytes proofs;
        bytes32 postAuthorityHash;
    }

    enum PortableChangeKind {
        SET_SIGNERS,
        SET_IMPLEMENTATION
    }

    struct PortableChange {
        PortableChangeKind kind;
        bytes data;
    }

    struct PortableUpdate {
        address account;
        bytes32 priorState;
        uint256 portableSeq;
        bytes32 chainScope;
        uint256 sourceChainId;
        PortableChange[] changes;
    }

    struct PortableStep {
        PortableUpdate update;
        bytes signatures;
        uint256[] allowedChainIds;
        bytes32 postAuthorityHash;
    }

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

    function typedFor(uint256 chainId, address verifyingContract, bytes32 structHash) internal pure returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, chainId, verifyingContract));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, structHash));
    }

    function authorityHash(address impl, uint256 updateNonce, Signer[] memory signers) internal pure returns (bytes32) {
        return keccak256(abi.encode(impl, updateNonce, signers));
    }

    function portableState(address impl, uint256 portableSeq, Signer[] memory signers) internal pure returns (bytes32) {
        return keccak256(abi.encode(impl, portableSeq, signers));
    }

    function portableStateNoSeq(address impl, Signer[] memory signers) internal pure returns (bytes32) {
        return keccak256(abi.encode(impl, signers));
    }

    function bootloaderExecuteHash(
        uint256 sourceChainId,
        address proxy,
        bytes32 state,
        address route,
        bytes[] memory calls
    ) internal pure returns (bytes32) {
        bytes memory hashes;
        for (uint256 i; i < calls.length; ++i) {
            hashes = bytes.concat(hashes, keccak256(calls[i]));
        }
        return typedFor(sourceChainId, proxy, keccak256(abi.encode(EXECUTE_TYPEHASH, state, route, keccak256(hashes))));
    }

    function acceptKeyHash(uint256 sourceChainId, address proxy, bytes32 state, bytes32 nextSigners, uint256 index)
        internal
        pure
        returns (bytes32)
    {
        return typedFor(sourceChainId, proxy, keccak256(abi.encode(KEY_PROOF_TYPEHASH, state, nextSigners, index)));
    }

    function userOpHash(uint256 sourceChainId, address entryPoint, PackedUserOperation memory op)
        internal
        pure
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                PACKED_USEROP_TYPEHASH,
                op.sender,
                op.nonce,
                keccak256(op.initCode),
                keccak256(op.callData),
                op.accountGasLimits,
                op.preVerificationGas,
                op.gasFees,
                keccak256(op.paymasterAndData)
            )
        );
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, EP_NAME_HASH, EP_VERSION_HASH, sourceChainId, entryPoint));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, structHash));
    }

    function validationUpdateHash(
        uint256 sourceChainId,
        address proxy,
        bytes32 state,
        bytes32 opHash,
        bytes memory execution
    ) internal pure returns (bytes32) {
        return typedFor(
            sourceChainId,
            proxy,
            keccak256(abi.encode(VALIDATION_TYPEHASH, UPDATE_VERSION, state, opHash, keccak256(execution)))
        );
    }

    function _frameHeader(uint256 mode, uint256 flags, address to, uint256 gasLimit, uint256 stateLimit)
        private
        pure
        returns (RLP.Encoder memory)
    {
        return RLP.encoder()
            .push(mode)
            .push(flags)
            .push(to)
            .push(RLP.encoder().push(gasLimit).push(stateLimit))
            .push(uint256(0));
    }

    /// @notice Canonical EIP-8141 sig_hash (elides PROOF signature bytes to [claim, length]).
    function frameSigHash(uint256 sourceChainId, address proxy, FramePayload memory req)
        internal
        pure
        returns (bytes32)
    {
        RLP.Encoder memory elided = RLP.encoder().push(abi.encodePacked(req.key, bytes32(0))).push(uint256(65));
        RLP.Encoder memory frames =
            RLP.encoder().push(_frameHeader(FRAME_PROOF, 0, FrameConstants.SECP256K1_VERIFIER, 6_000, 0).push(elided));
        if (req.deploy.length != 0) {
            frames.push(_frameHeader(FRAME_DEFAULT, 0, req.adapterFrames, 500_000, 1_500_000).push(req.deploy));
        }
        frames.push(_frameHeader(FRAME_VERIFY, FRAME_APPROVE_BOTH, proxy, 90_000, 0).push(req.verifyCalldata));
        frames.push(_frameHeader(FrameConstants.SENDER, 0, proxy, 300_000, 500_000).push(req.action));
        RLP.Encoder memory fees = RLP.encoder().push(uint256(2 ether)).push(uint256(1 gwei));
        RLP.Encoder memory txData = RLP.encoder()
            .push(sourceChainId)
            .push(RLP.encoder())
            .push(uint256(req.nonce))
            .push(proxy)
            .push(frames)
            .push(fees)
            .push(RLP.encoder());
        return keccak256(bytes.concat(hex"06", txData.encode()));
    }

    /// @notice EIP-8141 RPC transaction ID (hashes full PROOF frame calldata including signature bytes).
    function frameTxId(uint256 sourceChainId, address proxy, FramePayload memory req) internal pure returns (bytes32) {
        bytes memory fullProofData = abi.encodePacked(req.key, bytes32(0), req.proof);
        RLP.Encoder memory frames = RLP.encoder()
            .push(_frameHeader(FRAME_PROOF, 0, FrameConstants.SECP256K1_VERIFIER, 6_000, 0).push(fullProofData));
        if (req.deploy.length != 0) {
            frames.push(_frameHeader(FRAME_DEFAULT, 0, req.adapterFrames, 500_000, 1_500_000).push(req.deploy));
        }
        frames.push(_frameHeader(FRAME_VERIFY, FRAME_APPROVE_BOTH, proxy, 90_000, 0).push(req.verifyCalldata));
        frames.push(_frameHeader(FrameConstants.SENDER, 0, proxy, 300_000, 500_000).push(req.action));
        RLP.Encoder memory fees = RLP.encoder().push(uint256(2 ether)).push(uint256(1 gwei));
        RLP.Encoder memory txData = RLP.encoder()
            .push(sourceChainId)
            .push(RLP.encoder())
            .push(uint256(req.nonce))
            .push(proxy)
            .push(frames)
            .push(fees)
            .push(RLP.encoder());
        return keccak256(bytes.concat(hex"06", txData.encode()));
    }

    function encodeOptInSuffix(bytes memory payload, bytes32 chainScope) internal pure returns (bytes memory) {
        return abi.encodePacked(payload, OPT_IN_MAGIC, chainScope);
    }

    function extractTrailingOptIn(bytes memory payload, uint256 canonicalLength)
        internal
        pure
        returns (bool hasOptIn, bytes32 scope)
    {
        if (payload.length != canonicalLength + 36) return (false, bytes32(0));
        bytes4 magic;
        assembly ("memory-safe") {
            let ptr := add(add(payload, 32), canonicalLength)
            magic := mload(ptr)
            scope := mload(add(ptr, 4))
        }
        if (magic != OPT_IN_MAGIC) return (false, bytes32(0));
        return (true, scope);
    }

    /// @notice Encodes explicit cross-chain opt-in inside the 192-bit EntryPoint nonce key (0 extra signatures).
    /// Layout: [OPT_IN_MAGIC (32b) | scopeTag160 (160b) | seq (64b)]
    function encodeOptInNonce(bytes32 chainScope, uint64 seq) internal pure returns (uint256) {
        return (uint256(uint32(OPT_IN_MAGIC)) << 224) | (uint256(uint160(uint256(chainScope))) << 64) | uint256(seq);
    }

    function extractNonceOptIn(uint256 nonce) internal pure returns (bool hasOptIn, bytes20 scopeTag) {
        if (bytes4(uint32(nonce >> 224)) != OPT_IN_MAGIC) return (false, bytes20(0));
        return (true, bytes20(uint160(nonce >> 64)));
    }

    function chainAllowlistScope(uint256[] memory allowedChainIds) internal pure returns (bytes32) {
        return keccak256(abi.encode(allowedChainIds));
    }

    function scopeAllows(bytes32 chainScope, uint256 destChainId, uint256[] memory allowedChainIds)
        internal
        pure
        returns (bool)
    {
        if (chainScope == bytes32(0)) return false;
        if (chainScope == ANY_CHAIN_SCOPE) return true;
        if (chainScope != chainAllowlistScope(allowedChainIds)) return false;
        for (uint256 i; i < allowedChainIds.length; ++i) {
            if (allowedChainIds[i] == destChainId) return true;
        }
        return false;
    }

    function scopeTagAllows(bytes20 scopeTag, uint256 destChainId, uint256[] memory allowedChainIds)
        internal
        pure
        returns (bool)
    {
        if (scopeTag == bytes20(0)) return false;
        if (scopeTag == bytes20(uint160(uint256(ANY_CHAIN_SCOPE)))) return true;
        bytes32 full = chainAllowlistScope(allowedChainIds);
        if (scopeTag != bytes20(uint160(uint256(full)))) return false;
        for (uint256 i; i < allowedChainIds.length; ++i) {
            if (allowedChainIds[i] == destChainId) return true;
        }
        return false;
    }

    function hashPortableChanges(PortableChange[] memory changes) internal pure returns (bytes32) {
        bytes memory packed;
        for (uint256 i; i < changes.length; ++i) {
            packed = bytes.concat(packed, keccak256(abi.encode(changes[i].kind, keccak256(changes[i].data))));
        }
        return keccak256(packed);
    }

    function portableDomain(address account) internal pure returns (bytes32) {
        return keccak256(abi.encode(PORTABLE_DOMAIN_TYPEHASH, PORTABLE_NAME_HASH, PORTABLE_VERSION_HASH, account));
    }

    function portableUpdateDigest(PortableUpdate memory update) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                PORTABLE_UPDATE_TYPEHASH,
                update.account,
                update.priorState,
                update.portableSeq,
                update.chainScope,
                update.sourceChainId,
                hashPortableChanges(update.changes)
            )
        );
        return keccak256(abi.encodePacked(EIP712_PREFIX, portableDomain(update.account), structHash));
    }

    function portableAcceptKeyDigest(
        address account,
        bytes32 priorState,
        uint256 portableSeq,
        bytes32 chainScope,
        bytes32 nextSignersHash,
        uint256 index
    ) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                PORTABLE_ACCEPT_KEY_TYPEHASH, account, priorState, portableSeq, chainScope, nextSignersHash, index
            )
        );
        return keccak256(abi.encodePacked(EIP712_PREFIX, portableDomain(account), structHash));
    }
}

/// @notice Prototype delegatecall recovery module testing Approaches 1, 2, and 3 on real proxy storage.
/// @dev Lives strictly in tests. Does not modify production contracts, storage layout, or address derivation.
contract PortableRecoveryModule is KeyConfig {
    using PortableDigestLib for *;

    uint256 internal constant MAX_HOME_PROOF_AGE = 1 hours;

    struct RecoveryState {
        uint256 portableSeq;
        uint256 lastSyncedBlock;
        uint256 trustedHomeChainId;
        address trustedHomeAccount;
        address stateProofVerifier;
    }

    struct DecodedStep {
        bool hasSigners;
        Signer[] nextSigners;
        bytes[] keyProofs;
        bool hasImplementation;
        address nextImplementation;
        uint256 declaredUpdateNonce;
        bool hasDeclaredUpdateNonce;
    }

    error NonDesignatedUpdate();
    error DigestMismatch();
    error InvalidStepSignature();
    error InvalidKeyProof(uint256 index);
    error MissingCrossChainScope();
    error MissingExecutionProof();
    error StateMismatch();
    error SequenceMismatch();
    error IncompatibleImplementation();
    error UntrustedHome();
    error UnfinalizedProof();
    error StaleBlockNumber();
    error StaleProofTimestamp();
    error InvalidStateProof();
    error AlreadyConfigured();

    function _recovery() private pure returns (RecoveryState storage state) {
        bytes32 slot = PortableDigestLib.RECOVERY_SLOT;
        assembly ("memory-safe") {
            state.slot := slot
        }
    }

    function portableSeq() external view returns (uint256) {
        return _recovery().portableSeq;
    }

    function lastSyncedBlock() external view returns (uint256) {
        return _recovery().lastSyncedBlock;
    }

    function configureHomeChain(uint256 homeChainId, address homeAccount, address stateProofVerifier) external {
        require(msg.sender == address(this), AccountUpdates.Unauthorized());
        RecoveryState storage r = _recovery();
        require(r.trustedHomeAccount == address(0), AlreadyConfigured());
        r.trustedHomeChainId = homeChainId;
        r.trustedHomeAccount = homeAccount;
        r.stateProofVerifier = stateProofVerifier;
    }

    function setInitialPortableSeq(uint256 seq) external {
        require(msg.sender == address(this), AccountUpdates.Unauthorized());
        _recovery().portableSeq = seq;
    }

    // =========================================================================
    // Approach 1: Original signed history (strict 4-stage verification)
    // =========================================================================

    function importOriginalHistory(
        PortableDigestLib.OriginalStep[] calldata steps,
        bool requireExecutionProof,
        address executionProofVerifier,
        bool enforceLocalNonceMatch,
        AccountModular.Transport[] calldata localTransports
    ) external {
        require(steps.length != 0, NonDesignatedUpdate());
        for (uint256 i; i < steps.length; ++i) {
            _applyOriginalStep(
                steps[i], requireExecutionProof, executionProofVerifier, enforceLocalNonceMatch, localTransports
            );
        }
    }

    function _applyOriginalStep(
        PortableDigestLib.OriginalStep calldata step,
        bool requireExecutionProof,
        address executionProofVerifier,
        bool enforceLocalNonceMatch,
        AccountModular.Transport[] calldata localTransports
    ) private {
        // Stage 1: Decode ONLY designated account changes (never execute app calls or opaque initData).
        DecodedStep memory decoded = _decodeOriginalStep(step);

        // Verify continuity against current destination state.
        Signer[] memory current = _signers();
        address currentImpl = ERC1967Utils.getImplementation();
        if (step.context.verifyingContract != address(this)) revert StateMismatch();
        if (step.context.priorImplementation != currentImpl) revert StateMismatch();
        if (keccak256(abi.encode(step.context.priorSigners)) != keccak256(abi.encode(current))) {
            revert StateMismatch();
        }
        if (enforceLocalNonceMatch) {
            if (step.context.priorUpdateNonce != updateNonce()) revert SequenceMismatch();
            if (decoded.hasDeclaredUpdateNonce && decoded.declaredUpdateNonce != updateNonce()) {
                revert SequenceMismatch();
            }
        }

        // Stage 2: Recompute the actual source digest and verify current signer(s) + incoming key proofs.
        bytes32 digest = _recomputeAndVerifyOriginal(step, decoded, current);

        // Stage 3: Establish cross-chain permission (explicit opt-in in the signed payload).
        _requireOriginalCrossChainScope(step);

        // Stage 4: Optional finalized source-chain execution proof (mocked verifier).
        if (requireExecutionProof) {
            require(
                executionProofVerifier != address(0)
                    && MockExecutionProofVerifier(executionProofVerifier)
                        .isFinalized(step.context.sourceChainId, address(this), digest, step.postAuthorityHash),
                MissingExecutionProof()
            );
        }

        // Apply designated account changes locally (with destination-local implementation resolution & setup).
        _applyDecodedChanges(decoded, localTransports);
    }

    function _decodeOriginalStep(PortableDigestLib.OriginalStep calldata step)
        private
        pure
        returns (DecodedStep memory decoded)
    {
        if (step.kind == PortableDigestLib.OriginalStepKind.BOOTLOADER_FIRST_USE) {
            PortableDigestLib.BootloaderPayload memory p =
                abi.decode(step.originalPayload, (PortableDigestLib.BootloaderPayload));
            require(p.calls.length == 1 || p.calls.length == 2, NonDesignatedUpdate());
            for (uint256 i; i < p.calls.length; ++i) {
                bytes memory callData = p.calls[i];
                require(callData.length >= 4, NonDesignatedUpdate());
                bytes4 sel = _selector(callData);
                if (sel == Bootloader.setSigners.selector) {
                    require(!decoded.hasSigners && !decoded.hasImplementation, NonDesignatedUpdate());
                    (decoded.nextSigners, decoded.keyProofs) = abi.decode(_sliceFrom4(callData), (Signer[], bytes[]));
                    decoded.hasSigners = true;
                } else if (sel == Bootloader.migrate.selector) {
                    require(!decoded.hasImplementation, NonDesignatedUpdate());
                    // Opaque initData is intentionally discarded and NEVER replayed on destination.
                    (decoded.nextImplementation,) = abi.decode(_sliceFrom4(callData), (address, bytes));
                    decoded.hasImplementation = true;
                } else {
                    revert NonDesignatedUpdate();
                }
            }
            return decoded;
        }

        if (step.kind == PortableDigestLib.OriginalStepKind.FRAMES_TX) {
            PortableDigestLib.FramePayload memory f = abi.decode(step.originalPayload, (PortableDigestLib.FramePayload));
            return _decodeExecuteUpdates(f.action);
        }

        // USEROP_VALIDATION_UPDATE
        PortableDigestLib.UserOpPayload memory u = abi.decode(step.originalPayload, (PortableDigestLib.UserOpPayload));
        bytes memory sig = u.op.signature;
        require(sig.length >= 8 && _selector(sig) == UPDATE_VERSION, NonDesignatedUpdate());
        uint32 changeLen;
        assembly ("memory-safe") {
            changeLen := shr(224, mload(add(sig, 36)))
        }
        require(8 + uint256(changeLen) <= sig.length, NonDesignatedUpdate());
        bytes memory change = _slice(sig, 8, uint256(changeLen));
        // u.op.callData (application calls / payments) is intentionally NEVER decoded for execution.
        return _decodeExecuteUpdates(change);
    }

    function _decodeExecuteUpdates(bytes memory action) private pure returns (DecodedStep memory decoded) {
        require(
            action.length >= 4 && _selector(action) == AccountUpdates.executeUpdates.selector, NonDesignatedUpdate()
        );
        (uint256 declaredNonce, bytes[] memory calls) = abi.decode(_sliceFrom4(action), (uint256, bytes[]));
        require(
            keccak256(action) == keccak256(abi.encodeCall(AccountUpdates.executeUpdates, (declaredNonce, calls))),
            NonDesignatedUpdate()
        );
        require(calls.length == 1 || calls.length == 2, NonDesignatedUpdate());
        decoded.declaredUpdateNonce = declaredNonce;
        decoded.hasDeclaredUpdateNonce = true;
        for (uint256 i; i < calls.length; ++i) {
            bytes memory callData = calls[i];
            require(callData.length >= 4, NonDesignatedUpdate());
            bytes4 sel = _selector(callData);
            if (sel == AccountUpdates.updateSigners.selector) {
                require(!decoded.hasSigners && !decoded.hasImplementation, NonDesignatedUpdate());
                (decoded.nextSigners, decoded.keyProofs) = abi.decode(_sliceFrom4(callData), (Signer[], bytes[]));
                require(
                    keccak256(callData)
                        == keccak256(
                            abi.encodeCall(AccountUpdates.updateSigners, (decoded.nextSigners, decoded.keyProofs))
                        ),
                    NonDesignatedUpdate()
                );
                decoded.hasSigners = true;
            } else if (sel == AccountUpdates.updateImplementation.selector || sel == AccountUpdates.migrate.selector) {
                require(!decoded.hasImplementation, NonDesignatedUpdate());
                // Opaque initData is intentionally NOT replayed on destination.
                (address target, bytes memory initData) = abi.decode(_sliceFrom4(callData), (address, bytes));
                require(
                    keccak256(_sliceFrom4(callData)) == keccak256(abi.encode(target, initData)), NonDesignatedUpdate()
                );
                decoded.nextImplementation = target;
                decoded.hasImplementation = true;
            } else {
                // Rejects installTransport, removeTransport, execute, or any non-designated call.
                revert NonDesignatedUpdate();
            }
        }
    }

    function _recomputeAndVerifyOriginal(
        PortableDigestLib.OriginalStep calldata step,
        DecodedStep memory decoded,
        Signer[] memory current
    ) private view returns (bytes32 digest) {
        bytes32 priorAuth = PortableDigestLib.authorityHash(
            step.context.priorImplementation, step.context.priorUpdateNonce, step.context.priorSigners
        );

        if (step.kind == PortableDigestLib.OriginalStepKind.BOOTLOADER_FIRST_USE) {
            PortableDigestLib.BootloaderPayload memory p =
                abi.decode(step.originalPayload, (PortableDigestLib.BootloaderPayload));
            digest = PortableDigestLib.bootloaderExecuteHash(
                step.context.sourceChainId, step.context.verifyingContract, priorAuth, p.route, p.calls
            );
            require(digest == step.claimedHash, DigestMismatch());
            require(SignerLib.validate(current, digest, step.proofs), InvalidStepSignature());
        } else if (step.kind == PortableDigestLib.OriginalStepKind.FRAMES_TX) {
            PortableDigestLib.FramePayload memory f = abi.decode(step.originalPayload, (PortableDigestLib.FramePayload));
            // Verify VERIFY frame calldata binds the exact prior source authority.
            bytes memory verifyData = f.verifyCalldata;
            require(
                verifyData.length >= 36 && _selector(verifyData) == TransportFrames.verifyFrame.selector,
                NonDesignatedUpdate()
            );
            bytes32 verifyAuth;
            assembly ("memory-safe") {
                verifyAuth := mload(add(verifyData, 36))
            }
            require(verifyAuth == priorAuth, StateMismatch());
            // Recompute canonical EIP-8141 sig_hash (NOT RPC tx_hash).
            digest = PortableDigestLib.frameSigHash(step.context.sourceChainId, step.context.verifyingContract, f);
            require(digest == step.claimedHash, DigestMismatch());
            // Verify secp256k1 PROOF frame signature against current single ECDSA signer.
            bytes memory proofBytes = f.proof;
            require(keccak256(step.proofs) == keccak256(proofBytes), InvalidStepSignature());
            require(
                current.length == 1 && current[0].key.length == 20 && proofBytes.length == 65, InvalidStepSignature()
            );
            address expectedAddr = address(bytes20(current[0].key));
            require(f.key == bytes32(uint256(uint160(expectedAddr))), InvalidStepSignature());
            uint8 v = uint8(proofBytes[0]);
            bytes32 r;
            bytes32 s;
            assembly ("memory-safe") {
                let p := add(proofBytes, 33)
                r := mload(p)
                s := mload(add(p, 32))
            }
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, v + 27, r, s);
            require(err == ECDSA.RecoverError.NoError && recovered == expectedAddr, InvalidStepSignature());
        } else {
            PortableDigestLib.UserOpPayload memory u =
                abi.decode(step.originalPayload, (PortableDigestLib.UserOpPayload));
            require(u.op.sender == step.context.verifyingContract, StateMismatch());
            bytes memory sig = u.op.signature;
            uint32 changeLen;
            assembly ("memory-safe") {
                changeLen := shr(224, mload(add(sig, 36)))
            }
            bytes memory change = _slice(sig, 8, uint256(changeLen));
            bytes memory framedSigs = _slice(sig, 8 + uint256(changeLen), sig.length - (8 + uint256(changeLen)));
            bytes32 opHash = PortableDigestLib.userOpHash(step.context.sourceChainId, u.entryPoint, u.op);
            digest = PortableDigestLib.validationUpdateHash(
                step.context.sourceChainId, step.context.verifyingContract, priorAuth, opHash, change
            );
            require(digest == step.claimedHash, DigestMismatch());
            require(keccak256(framedSigs) == keccak256(step.proofs), InvalidStepSignature());
            require(SignerLib.validate(current, digest, step.proofs), InvalidStepSignature());
        }

        if (decoded.hasSigners) {
            _verifyIncomingProofs(
                current,
                decoded.nextSigners,
                decoded.keyProofs,
                step.context.sourceChainId,
                step.context.verifyingContract,
                priorAuth,
                false,
                0,
                bytes32(0)
            );
        }
    }

    function _requireOriginalCrossChainScope(PortableDigestLib.OriginalStep calldata step) private view {
        if (step.kind == PortableDigestLib.OriginalStepKind.BOOTLOADER_FIRST_USE) {
            PortableDigestLib.BootloaderPayload memory p =
                abi.decode(step.originalPayload, (PortableDigestLib.BootloaderPayload));
            // Look for explicit opt-in suffix on migrate's initData (covered by Execute signature).
            bytes memory lastCall = p.calls[p.calls.length - 1];
            require(_selector(lastCall) == Bootloader.migrate.selector, MissingCrossChainScope());
            (, bytes memory initData) = abi.decode(_sliceFrom4(lastCall), (address, bytes));
            require(
                initData.length >= 4 && _selector(initData) == AccountModular.activate.selector,
                MissingCrossChainScope()
            );
            (bytes32 expSigner, AccountModular.Transport[] memory transports) =
                abi.decode(_sliceFrom4(initData), (bytes32, AccountModular.Transport[]));
            uint256 canonicalLen = abi.encodeCall(AccountModular.activate, (expSigner, transports)).length;
            (bool hasOptIn, bytes32 scope) = PortableDigestLib.extractTrailingOptIn(initData, canonicalLen);
            require(
                hasOptIn && PortableDigestLib.scopeAllows(scope, block.chainid, step.context.allowedChainIds),
                MissingCrossChainScope()
            );
            return;
        }

        if (step.kind == PortableDigestLib.OriginalStepKind.FRAMES_TX) {
            PortableDigestLib.FramePayload memory f = abi.decode(step.originalPayload, (PortableDigestLib.FramePayload));
            // Look for explicit opt-in suffix on verifyFrame calldata (covered by EIP-8141 sig_hash).
            (bool hasOptIn, bytes32 scope) = PortableDigestLib.extractTrailingOptIn(f.verifyCalldata, 36);
            require(
                hasOptIn && PortableDigestLib.scopeAllows(scope, block.chainid, step.context.allowedChainIds),
                MissingCrossChainScope()
            );
            return;
        }

        // USEROP_VALIDATION_UPDATE: check 192-bit EntryPoint nonce key opt-in tag (covered by userOpHash).
        PortableDigestLib.UserOpPayload memory u = abi.decode(step.originalPayload, (PortableDigestLib.UserOpPayload));
        (bool ok, bytes20 scopeTag) = PortableDigestLib.extractNonceOptIn(u.op.nonce);
        require(
            ok && PortableDigestLib.scopeTagAllows(scopeTag, block.chainid, step.context.allowedChainIds),
            MissingCrossChainScope()
        );
    }

    // =========================================================================
    // Approach 2: Transport-independent portable update digest
    // =========================================================================

    function importPortableUpdates(
        PortableDigestLib.PortableStep[] calldata steps,
        bool requireExecutionProof,
        address executionProofVerifier,
        bool priorStateOnlyMode,
        AccountModular.Transport[] calldata localTransports
    ) external {
        require(steps.length != 0, NonDesignatedUpdate());
        for (uint256 i; i < steps.length; ++i) {
            _applyPortableStep(
                steps[i], requireExecutionProof, executionProofVerifier, priorStateOnlyMode, localTransports
            );
        }
    }

    function _applyPortableStep(
        PortableDigestLib.PortableStep calldata step,
        bool requireExecutionProof,
        address executionProofVerifier,
        bool priorStateOnlyMode,
        AccountModular.Transport[] calldata localTransports
    ) private {
        PortableDigestLib.PortableUpdate memory u = step.update;
        require(u.account == address(this), StateMismatch());
        require(
            PortableDigestLib.scopeAllows(u.chainScope, block.chainid, step.allowedChainIds), MissingCrossChainScope()
        );

        Signer[] memory current = _signers();
        address currentImpl = ERC1967Utils.getImplementation();
        uint256 currentSeq = _recovery().portableSeq;

        if (priorStateOnlyMode) {
            // Deliberately omits sequence number to test replay under return-to-prior-signer-list.
            require(u.priorState == PortableDigestLib.portableStateNoSeq(currentImpl, current), StateMismatch());
        } else {
            require(u.portableSeq == currentSeq, SequenceMismatch());
            require(u.priorState == PortableDigestLib.portableState(currentImpl, currentSeq, current), StateMismatch());
        }

        bytes32 digest = PortableDigestLib.portableUpdateDigest(u);
        require(SignerLib.validate(current, digest, step.signatures), InvalidStepSignature());

        if (requireExecutionProof) {
            require(
                executionProofVerifier != address(0)
                    && MockExecutionProofVerifier(executionProofVerifier)
                        .isFinalized(u.sourceChainId, address(this), digest, step.postAuthorityHash),
                MissingExecutionProof()
            );
        }

        DecodedStep memory decoded = _decodePortableChanges(u.changes);
        if (decoded.hasSigners) {
            _verifyIncomingProofs(
                current,
                decoded.nextSigners,
                decoded.keyProofs,
                0,
                address(this),
                u.priorState,
                true,
                u.portableSeq,
                u.chainScope
            );
        }

        _applyDecodedChanges(decoded, localTransports);
        if (!priorStateOnlyMode) {
            ++_recovery().portableSeq;
        }
    }

    function _decodePortableChanges(PortableDigestLib.PortableChange[] memory changes)
        private
        pure
        returns (DecodedStep memory decoded)
    {
        require(changes.length == 1 || changes.length == 2, NonDesignatedUpdate());
        for (uint256 i; i < changes.length; ++i) {
            if (changes[i].kind == PortableDigestLib.PortableChangeKind.SET_SIGNERS) {
                require(!decoded.hasSigners && !decoded.hasImplementation, NonDesignatedUpdate());
                (decoded.nextSigners, decoded.keyProofs) = abi.decode(changes[i].data, (Signer[], bytes[]));
                decoded.hasSigners = true;
            } else if (changes[i].kind == PortableDigestLib.PortableChangeKind.SET_IMPLEMENTATION) {
                require(!decoded.hasImplementation, NonDesignatedUpdate());
                decoded.nextImplementation = abi.decode(changes[i].data, (address));
                decoded.hasImplementation = true;
            } else {
                revert NonDesignatedUpdate();
            }
        }
    }

    // =========================================================================
    // Approach 3: Home-chain state proof (mocked finalized storage proof oracle)
    // =========================================================================

    function syncFromHome(
        PortableDigestLib.HomeStateProof calldata proof,
        AccountModular.Transport[] calldata localTransports
    ) external {
        RecoveryState storage r = _recovery();
        require(
            proof.homeChainId == r.trustedHomeChainId && proof.homeAccount == r.trustedHomeAccount
                && r.trustedHomeAccount != address(0),
            UntrustedHome()
        );
        require(proof.blockNumber > r.lastSyncedBlock, StaleBlockNumber());
        require(r.stateProofVerifier != address(0), InvalidStateProof());

        (bool okSigners, bool finalizedSigners, uint256 tsSigners) = MockStateProofVerifier(r.stateProofVerifier)
            .verifySignerStorage(
                proof.homeChainId, proof.homeAccount, proof.blockNumber, proof.signers, proof.homeUpdateNonce
            );
        require(okSigners, InvalidStateProof());
        require(finalizedSigners, UnfinalizedProof());
        require(block.timestamp <= tsSigners + MAX_HOME_PROOF_AGE, StaleProofTimestamp());

        _checkSignersMemory(proof.signers);
        _setSigners(proof.signers);
        ++_layout().updateNonce;

        // A proof of SIGNER_STORAGE (B) alone does NOT establish V2; a separate ERC-1967 implementation proof is required.
        if (proof.includeImplementation) {
            (bool okImpl, bool finalizedImpl,) = MockStateProofVerifier(r.stateProofVerifier)
                .verifyImplementationSlot(
                    proof.homeChainId,
                    proof.homeAccount,
                    proof.blockNumber,
                    proof.homeImplementation,
                    proof.homeImplementationCodeHash
                );
            require(okImpl && finalizedImpl, InvalidStateProof());
            require(
                proof.homeImplementation.code.length != 0
                    && proof.homeImplementation.codehash == proof.homeImplementationCodeHash,
                IncompatibleImplementation()
            );
            _applyImplementationLocally(proof.homeImplementation, proof.signers, localTransports);
        }

        r.lastSyncedBlock = proof.blockNumber;
    }

    // =========================================================================
    // Shared local state-transition & implementation resolution
    // =========================================================================

    function _applyDecodedChanges(DecodedStep memory decoded, AccountModular.Transport[] calldata localTransports)
        private
    {
        Signer[] memory effectiveSigners = _signers();
        if (decoded.hasSigners) {
            _checkSignersMemory(decoded.nextSigners);
            _setSigners(decoded.nextSigners);
            ++_layout().updateNonce;
            effectiveSigners = decoded.nextSigners;
        }
        if (decoded.hasImplementation) {
            _applyImplementationLocally(decoded.nextImplementation, effectiveSigners, localTransports);
        }
    }

    function _applyImplementationLocally(
        address targetImpl,
        Signer[] memory effectiveSigners,
        AccountModular.Transport[] calldata localTransports
    ) private {
        require(targetImpl != address(this) && targetImpl.code.length != 0, IncompatibleImplementation());
        // Resolve compatibility locally via checkSigners on the implementation contract itself.
        require(AccountAuth(targetImpl).checkSigners(effectiveSigners) == SIGNER_STORAGE, IncompatibleImplementation());
        require(
            ERC165Checker.supportsInterface(targetImpl, type(IAccountSigner).interfaceId), IncompatibleImplementation()
        );

        bytes32 expectedSignerHash = keccak256(abi.encode(effectiveSigners));
        ++_layout().updateNonce;
        ERC1967Utils.upgradeToAndCall(targetImpl, "");

        // Fresh destination chain: run destination-local activation with destination-local transports (never source initData).
        if (StorageSlot.getBytes32Slot(ACTIVATION_SLOT).value == 0) {
            Address.functionCall(
                address(this), abi.encodeCall(AccountModular.activate, (expectedSignerHash, localTransports))
            );
        }
        require(ERC1967Utils.getImplementation() == targetImpl, IncompatibleImplementation());
        require(IAccountSigner(address(this)).signerHash() == expectedSignerHash, IncompatibleImplementation());
    }

    function _verifyIncomingProofs(
        Signer[] memory current,
        Signer[] memory next,
        bytes[] memory proofs,
        uint256 sourceChainId,
        address verifyingContract,
        bytes32 priorState,
        bool portableProof,
        uint256 seq,
        bytes32 chainScope
    ) private view {
        require(proofs.length == next.length, AccountAuth.InvalidProofCount(next.length, proofs.length));
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            if (_retained(current, next[i])) {
                require(proofs[i].length == 0, InvalidKeyProof(i));
            } else {
                bytes32 proofDigest = portableProof
                    ? PortableDigestLib.portableAcceptKeyDigest(
                        verifyingContract, priorState, seq, chainScope, nextHash, i
                    )
                    : PortableDigestLib.acceptKeyHash(sourceChainId, verifyingContract, priorState, nextHash, i);
                require(proofs[i].length != 0 && SignerLib.verify(next[i], proofDigest, proofs[i]), InvalidKeyProof(i));
            }
        }
    }

    function _retained(Signer[] memory current, Signer memory proposed) private pure returns (bool) {
        bytes32 keyHash = keccak256(proposed.key);
        for (uint256 i; i < current.length; ++i) {
            if (current[i].verifier == proposed.verifier && keccak256(current[i].key) == keyHash) return true;
        }
        return false;
    }

    function _checkSignersMemory(Signer[] memory list) private view {
        require(list.length != 0, SignerLib.NoSigners());
        for (uint256 i; i < list.length; ++i) {
            require(address(list[i].verifier).code.length != 0, SignerLib.NotAVerifier(list[i].verifier));
            require(list[i].key.length != 0, SignerLib.EmptyKey());
            bytes32 keyHash = keccak256(list[i].key);
            for (uint256 j; j < i; ++j) {
                require(
                    list[i].verifier != list[j].verifier || keyHash != keccak256(list[j].key),
                    SignerLib.DuplicateSigner(list[i].verifier, list[i].key)
                );
            }
        }
    }

    function _selector(bytes memory data) private pure returns (bytes4 sel) {
        assembly ("memory-safe") {
            sel := mload(add(data, 32))
        }
    }

    function _sliceFrom4(bytes memory data) private pure returns (bytes memory out) {
        return _slice(data, 4, data.length - 4);
    }

    function _slice(bytes memory data, uint256 start, uint256 len) private pure returns (bytes memory) {
        return Bytes.slice(data, start, start + len);
    }
}

/// @notice Test-only prototype extension of Bootloader exposing a recovery entry point for fresh-chain tests.
/// @dev Etched at `core` ONLY during fresh-chain prototype recovery tests so proxy address derivation is untouched.
contract BootloaderRecoveryProto is AccountAuth {
    address private immutable FACTORY_ADDR;
    address private immutable CORE_ADDR;

    constructor(address factoryAddr, address coreAddr) {
        FACTORY_ADDR = factoryAddr;
        CORE_ADDR = coreAddr;
    }

    function initializeBootloader(Signer[] calldata initial) external {
        require(msg.sender == FACTORY_ADDR && address(this).code.length == 0, Bootloader.Unauthorized());
        _setSigners(initial);
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function recoverVia(address recoveryModule, bytes calldata data) external returns (bytes memory) {
        require(ERC1967Utils.getImplementation() == CORE_ADDR, Bootloader.Unauthorized());
        return Address.functionDelegateCall(recoveryModule, data);
    }
}

/// @notice Test-only Approach 3 follower starting with ZERO active local authority (empty signer list).
contract ZeroAuthorityFollower is KeyConfig {
    address private immutable RECOVERY_MODULE;

    error NoLocalAuthority();

    constructor(address recoveryModule) {
        RECOVERY_MODULE = recoveryModule;
    }

    function initializeFollower(uint256 homeChainId, address homeAccount, address stateProofVerifier) external {
        require(address(this).code.length == 0, AccountAuth.AlreadyInitialized());
        PortableRecoveryModule.RecoveryState storage r;
        bytes32 slot = PortableDigestLib.RECOVERY_SLOT;
        assembly ("memory-safe") {
            r.slot := slot
        }
        require(r.trustedHomeAccount == address(0), PortableRecoveryModule.AlreadyConfigured());
        r.trustedHomeChainId = homeChainId;
        r.trustedHomeAccount = homeAccount;
        r.stateProofVerifier = stateProofVerifier;
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function syncFromHome(
        PortableDigestLib.HomeStateProof calldata proof,
        AccountModular.Transport[] calldata localTransports
    ) external {
        Address.functionDelegateCall(
            RECOVERY_MODULE, abi.encodeCall(PortableRecoveryModule.syncFromHome, (proof, localTransports))
        );
    }

    receive() external payable {}

    fallback() external payable {
        revert NoLocalAuthority();
    }
}
