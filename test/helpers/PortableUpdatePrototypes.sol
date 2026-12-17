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
import {TransportConfigs} from "../../src/examples/TransportConfigs.sol";
import {TransportFrames} from "../../src/examples/transports/frames/TransportFrames.sol";
import {Eip8141Hash} from "./Eip8141Hash.sol";
import {HomeStateProof, MockExecutionProofVerifier, MockStateProofVerifier, Transition} from "./PortableEvidence.sol";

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

/// @notice Shared types and canonical source/portable digest recomputation for all three recovery approaches.
library PortableDigestLib {
    using RLP for RLP.Encoder;

    bytes4 internal constant OPT_IN_MAGIC = bytes4("PORT");
    bytes32 internal constant ANY_CHAIN_SCOPE = keccak256("PORTABLE_ANY_CHAIN");
    // Prototype-only ERC-7201 slot for the imported-sequence counter and home-chain sync metadata.
    // keccak256(abi.encode(uint256(keccak256("bootloader.prototype.PortableRecovery")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 internal constant RECOVERY_SLOT = 0x4c17a9c18a391b99d43479cc44a428b69103f17a368a4d2c7c0d29c64a852600;

    // EntryPoint v0.9 EIP-712 domain and PackedUserOperation typehash.
    bytes32 internal constant EP_NAME_HASH = keccak256("ERC4337");
    bytes32 internal constant EP_VERSION_HASH = keccak256("1");
    bytes32 internal constant PACKED_USEROP_TYPEHASH = keccak256(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
    );

    // Approach 2: transport- and chain-independent portable update EIP-712 constants.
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
    // Prospective extension only: an opt-in tag that also commits to the portable checkpoint.
    bytes32 internal constant PORTABLE_ORDER_TYPEHASH = keccak256("PortableOrder(bytes32 scope,bytes32 priorState)");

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

    /// @dev The exact source signing context. The importer recomputes the source digest from it.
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
        // Only the reviewed raw-evidence controls read this caller-supplied value.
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
        // Unsigned lookup hint: the digest of the source operation that carried out the same change.
        // The importer checks the observed transition against the signed changes, so a wrong hint fails.
        bytes32 originalDigest;
    }

    function typedFor(uint256 chainId, address verifyingContract, bytes32 structHash) internal pure returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, chainId, verifyingContract));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, structHash));
    }

    function authorityHash(address impl, uint256 updateNonce, Signer[] memory signers) internal pure returns (bytes32) {
        return keccak256(abi.encode(impl, updateNonce, signers));
    }

    function portableState(address impl, uint256 portableSeq, Signer[] memory signers) internal pure returns (bytes32) {
        return Transition.state(impl, portableSeq, signers);
    }

    function portableStateNoSeq(address impl, Signer[] memory signers) internal pure returns (bytes32) {
        return Transition.config(impl, signers);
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

    /// @dev The fixture's frame layout: one secp256k1 PROOF, an optional DEFAULT deploy, VERIFY and SENDER.
    function _frameTx(uint256 sourceChainId, address proxy, FramePayload memory req, bool elide)
        private
        pure
        returns (bytes memory)
    {
        RLP.Encoder memory proofFrame = _frameHeader(FRAME_PROOF, 0, FrameConstants.SECP256K1_VERIFIER, 6_000, 0);
        if (elide) {
            proofFrame.push(RLP.encoder().push(abi.encodePacked(req.key, bytes32(0))).push(uint256(65)));
        } else {
            proofFrame.push(abi.encodePacked(req.key, bytes32(0), req.proof));
        }
        RLP.Encoder memory frames = RLP.encoder().push(proofFrame);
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
        return bytes.concat(hex"06", txData.encode());
    }

    /// @notice EIP-8141 compute_sig_hash for the fixture's layout (the PROOF frame elided to [claim, 65]).
    function frameSigHash(uint256 sourceChainId, address proxy, FramePayload memory req)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(_frameTx(sourceChainId, proxy, req, true));
    }

    /// @notice The typed transaction with the proof bytes in place, for the generic EIP-8141 reader.
    function frameRaw(uint256 sourceChainId, address proxy, FramePayload memory req)
        internal
        pure
        returns (bytes memory)
    {
        return _frameTx(sourceChainId, proxy, req, false);
    }

    /// @notice EIP-8141 compute_tx_hash at ethereum/EIPs@7dbd3287: keccak(0x06 || rlp([sig_hash, witness_hash]))
    /// where witness_hash hashes the ordered digests of the proofs, each the data after its 64-byte claim.
    function frameTxId(uint256 sourceChainId, address proxy, FramePayload memory req) internal pure returns (bytes32) {
        bytes32[] memory digests = new bytes32[](1);
        digests[0] = keccak256(req.proof);
        return Eip8141Hash.txHash(frameSigHash(sourceChainId, proxy, req), digests);
    }

    /// @dev Prospective extension: the signed opt-in tag commits to the portable checkpoint as well.
    function orderedScope(bytes32 scope, bytes32 priorState) internal pure returns (bytes32) {
        return keccak256(abi.encode(PORTABLE_ORDER_TYPEHASH, scope, priorState));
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

    /// @notice Explicit cross-chain opt-in inside the 192-bit EntryPoint nonce key.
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

    function hashPortableChanges(PortableChange[] memory changes) internal pure returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](changes.length);
        for (uint256 i; i < changes.length; ++i) {
            hashes[i] = changeHash(changes[i]);
        }
        return keccak256(abi.encodePacked(hashes));
    }

    function changeHash(PortableChange memory change) internal pure returns (bytes32) {
        return keccak256(abi.encode(change.kind, keccak256(change.data)));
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

/// @notice Prototype delegatecall recovery module for Approaches 1, 2 and 3 on real proxy storage.
/// @dev Lives strictly in tests. The policy, home identity and evidence sources are fixed when the module is
/// deployed, so an importer cannot choose a weaker check. Each destination installs the module it trusts.
contract PortableRecoveryModule is KeyConfig {
    enum Policy {
        // Original or detached signatures plus finalized transition evidence, including the index attestation.
        Indexed,
        // Reviewed control: original signatures, raw evidence, source nonce must equal the destination nonce.
        StrictLocal,
        // Reviewed diagnostic: original signatures, raw evidence, no ordering at all.
        Relaxed,
        // Prospective extension: original signatures whose opt-in tag commits to the portable checkpoint,
        // plus finalized transition evidence without the index attestation.
        SignedOrder,
        // Signatures and portable sequence only. No execution evidence.
        SignaturesOnly,
        // Detached signatures over the prior configuration with no sequence.
        PriorOnly,
        // Finalized home-chain state.
        Home
    }

    struct Config {
        Policy policy;
        bool perChange;
        uint256 checkpoint;
        uint256 homeChain;
        address homeAccount;
        address aa;
        address secpVerifier;
        MockExecutionProofVerifier execution;
        MockStateProofVerifier state;
    }

    struct RecoveryState {
        uint256 imported;
        uint256 lastSyncedBlock;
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

    uint256 internal constant MAX_HOME_PROOF_AGE = 1 hours;

    address private immutable MODULE = address(this);
    Policy private immutable POLICY;
    // Sequencing unit: one per batch, or one per portable change (which matches updateNonce increments).
    bool private immutable PER_CHANGE;
    // The destination's portable sequence when the module was installed.
    uint256 private immutable CHECKPOINT;
    uint256 private immutable HOME_CHAIN;
    address private immutable HOME_ACCOUNT;
    address private immutable AA;
    address private immutable SECP_VERIFIER;
    MockExecutionProofVerifier private immutable EXECUTION;
    MockStateProofVerifier private immutable STATE;

    error PolicyDisabled();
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

    constructor(Config memory c) {
        POLICY = c.policy;
        PER_CHANGE = c.perChange;
        CHECKPOINT = c.checkpoint;
        HOME_CHAIN = c.homeChain;
        HOME_ACCOUNT = c.homeAccount;
        AA = c.aa;
        SECP_VERIFIER = c.secpVerifier;
        EXECUTION = c.execution;
        STATE = c.state;
    }

    function descriptor() public view returns (AccountModular.Transport memory) {
        bytes4[] memory selectors;
        if (POLICY == Policy.Home) {
            selectors = new bytes4[](2);
            selectors[0] = this.syncFromHome.selector;
            selectors[1] = this.lastSyncedBlock.selector;
        } else {
            selectors = new bytes4[](3);
            selectors[0] = this.importOriginalHistory.selector;
            selectors[1] = this.importPortableUpdates.selector;
            selectors[2] = this.portableSeq.selector;
        }
        return AccountModular.Transport(MODULE, selectors, address(0));
    }

    function _recovery() private pure returns (RecoveryState storage state) {
        bytes32 slot = PortableDigestLib.RECOVERY_SLOT;
        assembly ("memory-safe") {
            state.slot := slot
        }
    }

    function portableSeq() public view returns (uint256) {
        return CHECKPOINT + _recovery().imported;
    }

    function lastSyncedBlock() external view returns (uint256) {
        return _recovery().lastSyncedBlock;
    }

    // =========================================================================
    // Approach 1: original signed history
    // =========================================================================

    /// @return lookupGas Instrumentation only: gas spent inside the mocked evidence lookups.
    function importOriginalHistory(PortableDigestLib.OriginalStep[] calldata steps)
        external
        returns (uint256 lookupGas)
    {
        require(POLICY != Policy.Home && POLICY != Policy.PriorOnly, PolicyDisabled());
        require(steps.length != 0, NonDesignatedUpdate());
        for (uint256 i; i < steps.length; ++i) {
            lookupGas += _importOriginal(steps[i]);
        }
    }

    function _importOriginal(PortableDigestLib.OriginalStep calldata step) private returns (uint256 lookupGas) {
        // Stage 1: decode only designated account changes. Application calls and initData are never run.
        DecodedStep memory decoded = _decodeOriginalStep(step);
        Signer[] memory current = _signers();
        address impl = ERC1967Utils.getImplementation();
        require(
            step.context.sourceChainId == HOME_CHAIN && step.context.verifyingContract == address(this)
                && address(this) == HOME_ACCOUNT && step.context.priorImplementation == impl
                && keccak256(abi.encode(step.context.priorSigners)) == keccak256(abi.encode(current)),
            StateMismatch()
        );
        if (POLICY == Policy.StrictLocal) {
            require(step.context.priorUpdateNonce == updateNonce(), SequenceMismatch());
        }
        // Stage 2: recompute the source digest from the exact source context and verify the signatures.
        // The source nonce is used as recorded. The destination nonce is never substituted.
        bytes32 digest = _recomputeAndVerifyOriginal(step, decoded, current);
        require(
            !decoded.hasDeclaredUpdateNonce || decoded.declaredUpdateNonce == step.context.priorUpdateNonce,
            StateMismatch()
        );
        // Stage 3: the signed bytes must carry cross-chain consent (and, for SignedOrder, the checkpoint).
        uint256 seq = portableSeq();
        _requireOriginalCrossChainScope(step, Transition.state(impl, seq, current));
        // Stage 4: finalized source evidence for the original digest.
        if (POLICY != Policy.SignaturesOnly) {
            lookupGas = _evidence(digest, step.postAuthorityHash, decoded, current, impl, seq);
        }
        _applyDecodedChanges(decoded);
        // The reviewed controls never advanced the portable sequence. SignaturesOnly has nothing to order by.
        if (POLICY == Policy.Indexed || POLICY == Policy.SignedOrder) _advance(decoded);
    }

    // =========================================================================
    // Approach 2: detached portable approvals
    // =========================================================================

    /// @dev A detached approval proves consent to a portable transition. Only the source observation proves
    /// that the same transition happened. No detached digest is ever registered as executed.
    function importPortableUpdates(PortableDigestLib.PortableStep[] calldata steps)
        external
        returns (uint256 lookupGas)
    {
        require(
            POLICY == Policy.Indexed || POLICY == Policy.SignaturesOnly || POLICY == Policy.PriorOnly, PolicyDisabled()
        );
        require(steps.length != 0, NonDesignatedUpdate());
        for (uint256 i; i < steps.length; ++i) {
            lookupGas += _importDetached(steps[i]);
        }
    }

    function _importDetached(PortableDigestLib.PortableStep calldata step) private returns (uint256 lookupGas) {
        PortableDigestLib.PortableUpdate memory u = step.update;
        require(
            u.account == address(this) && address(this) == HOME_ACCOUNT && u.sourceChainId == HOME_CHAIN,
            StateMismatch()
        );
        require(
            PortableDigestLib.scopeAllows(u.chainScope, block.chainid, step.allowedChainIds), MissingCrossChainScope()
        );
        Signer[] memory current = _signers();
        address impl = ERC1967Utils.getImplementation();
        if (POLICY == Policy.PriorOnly) {
            require(u.priorState == Transition.config(impl, current), StateMismatch());
        } else {
            require(u.portableSeq == portableSeq(), SequenceMismatch());
            require(u.priorState == Transition.state(impl, u.portableSeq, current), StateMismatch());
        }
        require(
            SignerLib.validate(current, PortableDigestLib.portableUpdateDigest(u), step.signatures),
            InvalidStepSignature()
        );
        DecodedStep memory decoded = _decodePortableChanges(u.changes);
        if (decoded.hasSigners) {
            _verifyIncomingProofs(
                current, decoded.nextSigners, decoded.keyProofs, true, 0, u.priorState, u.portableSeq, u.chainScope
            );
        }
        if (POLICY == Policy.Indexed) {
            lookupGas = _evidence(step.originalDigest, bytes32(0), decoded, current, impl, u.portableSeq);
        }
        _applyDecodedChanges(decoded);
        if (POLICY != Policy.PriorOnly) _advance(decoded);
    }

    /// @dev Raw evidence (reviewed controls): the original digest executed with the claimed post-authority.
    /// Transition evidence: the observed source transition maps to exactly the changes being applied here,
    /// from the destination's current configuration. Indexed additionally checks the attested position.
    function _evidence(
        bytes32 digest,
        bytes32 expectedPost,
        DecodedStep memory decoded,
        Signer[] memory current,
        address impl,
        uint256 seq
    ) private view returns (uint256 lookupGas) {
        uint256 before = gasleft();
        MockExecutionProofVerifier.Evidence memory e = EXECUTION.lookup(HOME_CHAIN, address(this), digest);
        lookupGas = before - gasleft();
        require(e.postAuthority != 0, MissingExecutionProof());
        if (POLICY == Policy.StrictLocal || POLICY == Policy.Relaxed) {
            require(e.postAuthority == expectedPost, MissingExecutionProof());
            return lookupGas;
        }
        require(e.priorConfig == Transition.config(impl, current), StateMismatch());
        require(e.rotate == decoded.hasSigners && e.migrate == decoded.hasImplementation, StateMismatch());
        require(
            e.resultConfig
                == Transition.config(
                    decoded.hasImplementation ? decoded.nextImplementation : impl,
                    decoded.hasSigners ? decoded.nextSigners : current
                ),
            StateMismatch()
        );
        if (POLICY == Policy.Indexed) {
            uint256 attested = PER_CHANGE ? e.changes - _count(decoded) : e.batches - 1;
            require(attested == seq, SequenceMismatch());
        }
    }

    function _count(DecodedStep memory decoded) private pure returns (uint256) {
        return (decoded.hasSigners ? 1 : 0) + (decoded.hasImplementation ? 1 : 0);
    }

    function _advance(DecodedStep memory decoded) private {
        _recovery().imported += PER_CHANGE ? _count(decoded) : 1;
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
                    // Opaque initData is intentionally discarded and never replayed on the destination.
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

        PortableDigestLib.UserOpPayload memory u = abi.decode(step.originalPayload, (PortableDigestLib.UserOpPayload));
        bytes memory sig = u.op.signature;
        require(sig.length >= 8 && _selector(sig) == UPDATE_VERSION, NonDesignatedUpdate());
        uint32 changeLen;
        assembly ("memory-safe") {
            changeLen := shr(224, mload(add(sig, 36)))
        }
        require(8 + uint256(changeLen) <= sig.length, NonDesignatedUpdate());
        // u.op.callData (application calls and payments) is never decoded for execution.
        return _decodeExecuteUpdates(_slice(sig, 8, uint256(changeLen)));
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
                // Opaque initData is intentionally not replayed on the destination.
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
            // The VERIFY frame binds the exact prior source authority.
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
            // The PROOF signs EIP-8141 compute_sig_hash, never the identifying transaction hash.
            digest = PortableDigestLib.frameSigHash(step.context.sourceChainId, step.context.verifyingContract, f);
            require(digest == step.claimedHash, DigestMismatch());
            bytes memory proofBytes = f.proof;
            require(keccak256(step.proofs) == keccak256(proofBytes), InvalidStepSignature());
            require(
                current.length == 1 && address(current[0].verifier) == SECP_VERIFIER && current[0].key.length == 20
                    && proofBytes.length == 65,
                InvalidStepSignature()
            );
            address expectedAddr = address(bytes20(current[0].key));
            require(f.key == bytes32(uint256(uint160(expectedAddr))), InvalidStepSignature());
            uint8 v = uint8(proofBytes[0]);
            require(v <= 1, InvalidStepSignature());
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
                current, decoded.nextSigners, decoded.keyProofs, false, step.context.sourceChainId, priorAuth, 0, 0
            );
        }
    }

    function _requireOriginalCrossChainScope(PortableDigestLib.OriginalStep calldata step, bytes32 prior) private view {
        uint256[] memory ids = step.context.allowedChainIds;
        bytes32 scope = ids.length == 0 ? PortableDigestLib.ANY_CHAIN_SCOPE : PortableDigestLib.chainAllowlistScope(ids);
        require(PortableDigestLib.scopeAllows(scope, block.chainid, ids), MissingCrossChainScope());
        if (POLICY == Policy.SignedOrder) scope = PortableDigestLib.orderedScope(scope, prior);

        if (step.kind == PortableDigestLib.OriginalStepKind.USEROP_VALIDATION_UPDATE) {
            PortableDigestLib.UserOpPayload memory u =
                abi.decode(step.originalPayload, (PortableDigestLib.UserOpPayload));
            (bool ok, bytes20 tag) = PortableDigestLib.extractNonceOptIn(u.op.nonce);
            require(ok && tag == bytes20(uint160(uint256(scope))), MissingCrossChainScope());
            return;
        }

        bytes memory tagged;
        uint256 len;
        if (step.kind == PortableDigestLib.OriginalStepKind.BOOTLOADER_FIRST_USE) {
            PortableDigestLib.BootloaderPayload memory p =
                abi.decode(step.originalPayload, (PortableDigestLib.BootloaderPayload));
            bytes memory lastCall = p.calls[p.calls.length - 1];
            require(_selector(lastCall) == Bootloader.migrate.selector, MissingCrossChainScope());
            (, tagged) = abi.decode(_sliceFrom4(lastCall), (address, bytes));
            require(
                tagged.length >= 4 && _selector(tagged) == AccountModular.activate.selector, MissingCrossChainScope()
            );
            (bytes32 signerHash, AccountModular.Transport[] memory transports) =
                abi.decode(_sliceFrom4(tagged), (bytes32, AccountModular.Transport[]));
            len = abi.encodeCall(AccountModular.activate, (signerHash, transports)).length;
        } else {
            tagged = abi.decode(step.originalPayload, (PortableDigestLib.FramePayload)).verifyCalldata;
            len = 36;
        }
        (bool optedIn, bytes32 signedScope) = PortableDigestLib.extractTrailingOptIn(tagged, len);
        require(optedIn && signedScope == scope, MissingCrossChainScope());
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
            } else {
                require(!decoded.hasImplementation, NonDesignatedUpdate());
                decoded.nextImplementation = abi.decode(changes[i].data, (address));
                decoded.hasImplementation = true;
            }
        }
    }

    // =========================================================================
    // Approach 3: finalized home-chain state
    // =========================================================================

    /// @dev The trusted home and the evidence source are part of the installed module configuration.
    function syncFromHome(HomeStateProof calldata proof) external returns (uint256 lookupGas) {
        require(
            POLICY == Policy.Home && proof.homeChainId == HOME_CHAIN && proof.homeAccount == HOME_ACCOUNT,
            UntrustedHome()
        );
        RecoveryState storage r = _recovery();
        require(proof.blockNumber > r.lastSyncedBlock, StaleBlockNumber());

        uint256 before = gasleft();
        (MockStateProofVerifier.Snapshot memory snap, uint256 latest) =
            STATE.lookup(HOME_CHAIN, HOME_ACCOUNT, proof.blockNumber);
        lookupGas = before - gasleft();
        require(
            snap.timestamp != 0 && snap.signerStorage == keccak256(abi.encode(proof.signers, proof.homeUpdateNonce))
                && snap.timestamp == proof.timestamp,
            InvalidStateProof()
        );
        require(snap.finalized, UnfinalizedProof());
        // A finalized but superseded home state is stale.
        require(proof.blockNumber == latest, StaleBlockNumber());
        require(
            snap.timestamp <= block.timestamp && block.timestamp <= snap.timestamp + MAX_HOME_PROOF_AGE,
            StaleProofTimestamp()
        );

        _checkSignersMemory(proof.signers);
        if (keccak256(abi.encode(_signers())) != keccak256(abi.encode(proof.signers))) {
            _setSigners(proof.signers);
            ++_layout().updateNonce;
        }
        // Proof of the signer namespace alone never establishes the implementation.
        if (proof.includeImplementation) {
            require(
                snap.implementation
                    == keccak256(abi.encode(proof.homeImplementation, proof.homeImplementationCodeHash)),
                InvalidStateProof()
            );
            require(
                proof.homeImplementation.code.length != 0
                    && proof.homeImplementation.codehash == proof.homeImplementationCodeHash,
                IncompatibleImplementation()
            );
            if (proof.homeImplementation != ERC1967Utils.getImplementation()) {
                _applyImplementationLocally(proof.homeImplementation, proof.signers);
            }
        }
        r.lastSyncedBlock = proof.blockNumber;
    }

    // =========================================================================
    // Shared local state transition and implementation resolution
    // =========================================================================

    function _applyDecodedChanges(DecodedStep memory decoded) private {
        Signer[] memory effectiveSigners = _signers();
        if (decoded.hasSigners) {
            _checkSignersMemory(decoded.nextSigners);
            _setSigners(decoded.nextSigners);
            ++_layout().updateNonce;
            effectiveSigners = decoded.nextSigners;
        }
        if (decoded.hasImplementation) {
            _applyImplementationLocally(decoded.nextImplementation, effectiveSigners);
        }
    }

    /// @dev Resolves the implementation on this chain and, on a chain where the account was never activated,
    /// activates it with this chain's own transports (ERC-4337 and this module). Source initData never runs.
    function _applyImplementationLocally(address targetImpl, Signer[] memory effectiveSigners) private {
        require(targetImpl != address(this) && targetImpl.code.length != 0, IncompatibleImplementation());
        require(AccountAuth(targetImpl).checkSigners(effectiveSigners) == SIGNER_STORAGE, IncompatibleImplementation());
        require(
            ERC165Checker.supportsInterface(targetImpl, type(IAccountSigner).interfaceId), IncompatibleImplementation()
        );

        bytes32 expectedSignerHash = keccak256(abi.encode(effectiveSigners));
        ++_layout().updateNonce;
        ERC1967Utils.upgradeToAndCall(targetImpl, "");
        if (StorageSlot.getBytes32Slot(ACTIVATION_SLOT).value == 0) {
            AccountModular.Transport[] memory localTransports = new AccountModular.Transport[](2);
            localTransports[0] = TransportConfigs.erc4337(AA);
            localTransports[1] = descriptor();
            Address.functionCall(
                address(this), abi.encodeCall(AccountModular.activate, (expectedSignerHash, localTransports))
            );
        }
        require(ERC1967Utils.getImplementation() == targetImpl, IncompatibleImplementation());
        require(IAccountSigner(address(this)).signerHash() == expectedSignerHash, IncompatibleImplementation());
    }

    /// @dev Possession proofs for incoming signers: the source AcceptKey for original history, or the
    /// chain-independent PortableAcceptKey for a detached update. Both bind the prior state and the new list.
    function _verifyIncomingProofs(
        Signer[] memory current,
        Signer[] memory next,
        bytes[] memory proofs,
        bool portable,
        uint256 sourceChainId,
        bytes32 priorState,
        uint256 seq,
        bytes32 chainScope
    ) private view {
        require(proofs.length == next.length, AccountAuth.InvalidProofCount(next.length, proofs.length));
        bytes32 nextHash = keccak256(abi.encode(next));
        for (uint256 i; i < next.length; ++i) {
            if (_retained(current, next[i])) {
                require(proofs[i].length == 0, InvalidKeyProof(i));
            } else {
                bytes32 proofDigest = portable
                    ? PortableDigestLib.portableAcceptKeyDigest(address(this), priorState, seq, chainScope, nextHash, i)
                    : PortableDigestLib.acceptKeyHash(sourceChainId, address(this), priorState, nextHash, i);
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

/// @notice SIMULATED Bootloader change: the unchanged Bootloader plus one permissionless recovery entry point.
/// @dev Deployed by the fixture over the canonical Bootloader address on the destination only, with its
/// constructor run at that address so SELF and FACTORY match the original. Every Bootloader path, including
/// executeWithSignature for the initial signers, stays available. No production contract has this entry point.
contract BootloaderRecoveryProto is Bootloader {
    address private immutable MODULE;

    constructor(address module) {
        MODULE = module;
    }

    function recoverVia(bytes calldata data) external returns (uint256 lookupGas) {
        require(ERC1967Utils.getImplementation() == SELF, Unauthorized());
        bytes4 selector = bytes4(data);
        require(
            selector == PortableRecoveryModule.importOriginalHistory.selector
                || selector == PortableRecoveryModule.importPortableUpdates.selector
                || selector == PortableRecoveryModule.syncFromHome.selector,
            Unauthorized()
        );
        return abi.decode(Address.functionDelegateCall(MODULE, data), (uint256));
    }
}

/// @notice Separate-address control for Approach 3. It starts with no signers, so no key has authority, but the
/// current factory cannot place it at the account's original address.
contract ZeroAuthorityFollower is KeyConfig {
    address private immutable RECOVERY_MODULE;

    error NoLocalAuthority();

    constructor(address recoveryModule) {
        RECOVERY_MODULE = recoveryModule;
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function syncFromHome(HomeStateProof calldata proof) external returns (uint256 lookupGas) {
        return abi.decode(
            Address.functionDelegateCall(RECOVERY_MODULE, abi.encodeCall(PortableRecoveryModule.syncFromHome, (proof))),
            (uint256)
        );
    }

    receive() external payable {}

    fallback() external payable {
        revert NoLocalAuthority();
    }
}
