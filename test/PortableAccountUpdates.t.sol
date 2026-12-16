// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {Eip8141Hash} from "./helpers/Eip8141Hash.sol";
import {PortableHistoryBase} from "./helpers/PortableHistoryBase.sol";
import {
    HomeStateProof,
    MockExecutionProofVerifier,
    SourceRecord,
    SourceState,
    Transition
} from "./helpers/PortableEvidence.sol";
import {
    BootloaderRecoveryProto,
    NoAuthorityVerifier,
    PortableDigestLib,
    PortableRecoveryModule,
    ZeroAuthorityFollower
} from "./helpers/PortableUpdatePrototypes.sol";

/// @notice Shared scenario builders for the smaller source histories used by individual tests.
abstract contract PortableScenarios is PortableHistoryBase {
    PortableRecoveryModule.Policy internal constant INDEXED = PortableRecoveryModule.Policy.Indexed;
    PortableRecoveryModule.Policy internal constant STRICT = PortableRecoveryModule.Policy.StrictLocal;
    PortableRecoveryModule.Policy internal constant RELAXED = PortableRecoveryModule.Policy.Relaxed;
    PortableRecoveryModule.Policy internal constant SIGNED_ORDER = PortableRecoveryModule.Policy.SignedOrder;
    PortableRecoveryModule.Policy internal constant SIGS_ONLY = PortableRecoveryModule.Policy.SignaturesOnly;
    PortableRecoveryModule.Policy internal constant PRIOR_ONLY = PortableRecoveryModule.Policy.PriorOnly;
    PortableRecoveryModule.Policy internal constant HOME = PortableRecoveryModule.Policy.Home;

    struct RoundTrip {
        PortableDigestLib.OriginalStep[] steps;
        SourceRecord[] records;
    }

    /// @dev The install record of a source account created with `_direct`, as the publisher would observe it.
    function _installRecord(bytes memory setup) internal view returns (SourceRecord memory r) {
        r.chainId = SOURCE_CHAIN_ID;
        r.account = proxy;
        r.height = vm.getBlockNumber();
        r.originalDigest = _installationHash(address(this), _ecdsa(addrA), implementation, setup);
        r.prior = SourceState(address(core), 0, _list(_ecdsa(addrA)));
        r.result = _read();
    }

    /// @notice Source: install V1 with [A], Frames A -> B, Frames B -> A. Every operation carries the opt-in tag
    /// selected by `opts`. Returns the two rotations and all three observations.
    function _captureRoundTrip(uint256 blank, HistoryOptions memory opts) internal returns (RoundTrip memory t) {
        assertTrue(vm.revertToState(blank));
        _initChain(SOURCE_CHAIN_ID);
        if (opts.orderedTag) opts.optIn = true;
        vm.roll(HOME_BLOCK_STEP1);
        bytes memory setup = _setup(_twoTransports(_aa(), _frames()));
        _direct(_aa(), _frames());
        t.records = new SourceRecord[](3);
        t.steps = new PortableDigestLib.OriginalStep[](2);
        t.records[0] = _installRecord(setup);

        vm.roll(HOME_BLOCK_STEP2);
        FrameStep memory ab =
            _submitFrameUpdate(_single(1, _provenAt(addrB, KEY_B, account.authorityHash())), KEY_A, opts, 1);
        vm.roll(HOME_BLOCK_STEP3);
        FrameStep memory ba =
            _submitFrameUpdate(_single(2, _provenAt(addrA, KEY_A, account.authorityHash())), KEY_B, opts, 2);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(addrA))));
        (t.steps[0], t.steps[1]) = (ab.original, ba.original);
        (t.records[1], t.records[2]) = (ab.record, ba.record);
        assertTrue(vm.revertToState(blank));
    }

    function _publish(SourceRecord[] memory records) internal {
        for (uint256 i; i < records.length; ++i) {
            execMock.observe(records[i]);
        }
    }

    function _importOriginal(PortableDigestLib.OriginalStep[] memory steps) internal {
        PortableRecoveryModule(proxy).importOriginalHistory(steps);
    }

    function _importDetached(PortableDigestLib.PortableStep[] memory steps) internal {
        PortableRecoveryModule(proxy).importPortableUpdates(steps);
    }

    function _sync(HomeStateProof memory p) internal {
        PortableRecoveryModule(proxy).syncFromHome(p);
    }

    function _signers(address target) internal view returns (bytes memory) {
        return abi.encode(AccountModular(payable(target)).signers());
    }

    function _listOf(address who) internal view returns (bytes memory) {
        return abi.encode(_list(_ecdsa(who)));
    }

    function _implOf(address target) internal view returns (address) {
        return address(uint160(uint256(vm.load(target, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    /// @dev A detached rotation of `from` to [next] at `seq`, signed by `signerKey` with `next`'s portable proof.
    function _rotation(
        address impl,
        uint256 seq,
        address from,
        address next,
        uint256 signerKey,
        uint256 nextKey,
        bytes32 scope,
        uint256[] memory ids
    ) internal view returns (PortableDigestLib.PortableStep memory) {
        Signer[] memory prior = _list(_ecdsa(from));
        return _detached(
            SourceState(impl, 0, prior),
            seq,
            scope,
            ids,
            _one(_portableSignersChange(impl, seq, prior, _list(_ecdsa(next)), _keysFor(nextKey), scope, false)),
            signerKey
        );
    }

    function _wrap(PortableDigestLib.PortableStep memory s)
        internal
        pure
        returns (PortableDigestLib.PortableStep[] memory one)
    {
        one = new PortableDigestLib.PortableStep[](1);
        one[0] = s;
    }
}

/// @notice The captured source history, signing actions and EIP-8141 identities.
contract PortableSourceHistoryTest is PortableScenarios {
    function testSourceHistoryAndSigningActions() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));
        assertTrue(h.step3UpdateCommittedBeforeApp);
        assertTrue(h.step3AppSucceeded);
        assertEq(h.sourcePayments, 1);
        assertEq(h.sourcePaymentTotal, PAYMENT_AMOUNT);
        assertEq(h.sourceMarkerHits, 1);
        assertEq(h.sourceFinalUpdateNonce, 3);
        assertEq(h.sourceFinalPortableSeq, 3);
        // Source operations: install approval and UserOp (A), B's AcceptKey and the Frames proof (A), B's UserOp.
        assertEq(h.originalSignatures, 5);
        assertEq(h.localSignatures, 0);
        // Detached approvals: A for step 1, A and B's portable proof for step 2, B for step 3.
        assertEq(h.detachedSignatures, 4);
        for (uint256 i; i < 3; ++i) {
            bytes32 detached = PortableDigestLib.portableUpdateDigest(h.portableSteps[i].update);
            assertEq(h.records[i].originalDigest, h.originalSteps[i].claimedHash);
            assertEq(h.portableSteps[i].originalDigest, h.records[i].originalDigest);
            assertNotEq(detached, h.records[i].originalDigest);
        }

        CapturedHistory memory d = _captureSourceHistory(blank, _divergentOpts(true));
        assertEq(d.sourceFinalUpdateNonce, 4);
        assertEq(d.sourceFinalPortableSeq, 3);
        assertEq(d.localSignatures, 1);
        assertEq(d.originalSignatures, 5);
        assertEq(d.detachedSignatures, 4);
        assertNotEq(d.sourceAfterStep1Auth, d.sourceAfterTransportAuth);
        assertEq(d.sourceAfterStep1PortableState, d.sourceAfterTransportPortableState);
        assertEq(d.originalSteps[1].context.priorUpdateNonce, 2);
        assertEq(d.sourceFinalPortableState, h.sourceFinalPortableState);
    }

    /// @notice The generic reader reproduces every vector in ethereum/EIPs@7dbd3287
    /// assets/eip-8141/transaction-hash-vectors.json, copied unchanged into test/fixtures.
    function testFrameHashesMatchPinnedEip8141Vectors() public view {
        string memory json = vm.readFile("test/fixtures/eip8141-transaction-hash-vectors.json");
        uint256[5] memory proofCounts = [uint256(0), 1, 2, 2, 2];
        for (uint256 i; i < 5; ++i) {
            string memory at = string.concat("[", vm.toString(i), "]");
            Eip8141Hash.Hashes memory got =
                Eip8141Hash.fromRaw(vm.parseJsonBytes(json, string.concat(at, ".rawTransaction")));
            assertEq(got.sigHash, vm.parseJsonBytes32(json, string.concat(at, ".sigHash")));
            assertEq(got.witnessHash, vm.parseJsonBytes32(json, string.concat(at, ".witnessHash")));
            assertEq(got.txHash, vm.parseJsonBytes32(json, string.concat(at, ".txHash")));
            assertEq(got.proofDigests.length, proofCounts[i]);
            bytes32[] memory digests = new bytes32[](proofCounts[i]);
            for (uint256 j; j < proofCounts[i]; ++j) {
                digests[j] = vm.parseJsonBytes32(json, string.concat(at, ".proofDigests[", vm.toString(j), "]"));
                assertEq(got.proofDigests[j], digests[j]);
            }
            assertEq(Eip8141Hash.txHash(got.sigHash, digests), got.txHash);
        }
        // The mixed vector also gives one proof by its bytes: its digest takes the same place.
        assertEq(
            keccak256(vm.parseJsonBytes(json, "[2].partial.proofInputs[1].proof")),
            vm.parseJsonBytes32(json, "[2].proofDigests[1]")
        );
    }

    /// @notice Exact equality for the fixture's own Frames transaction, through the same generic reader.
    function testStep2FrameIdentity() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        Eip8141Hash.Hashes memory got = Eip8141Hash.fromRaw(h.step2FrameRaw);
        assertEq(got.sigHash, h.step2FrameSigHash);
        assertEq(got.txHash, h.step2FrameTxId);
        assertEq(got.proofDigests.length, 1);
        assertEq(got.proofDigests[0], keccak256(h.originalSteps[1].proofs));
        assertEq(got.witnessHash, keccak256(abi.encodePacked(keccak256(h.originalSteps[1].proofs))));
        assertNotEq(h.step2FrameSigHash, h.step2FrameTxId);

        // A's proof verifies over sig_hash only.
        bytes memory proof = h.originalSteps[1].proofs;
        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            r := mload(add(proof, 33))
            s := mload(add(proof, 65))
        }
        (address signer,,) = ECDSA.tryRecover(h.step2FrameSigHash, uint8(proof[0]) + 27, r, s);
        assertEq(signer, addrA);
        (signer,,) = ECDSA.tryRecover(h.step2FrameTxId, uint8(proof[0]) + 27, r, s);
        assertNotEq(signer, addrA);
    }
}

/// @notice Item 1: the same source history (V1 with A via ERC-4337, a source-only transport install, Frames
/// rotation A -> B, then V2 and one payment in a UserOp) against each verification policy.
contract OriginalHistoryComparisonTest is PortableScenarios {
    function testOriginalPayloadWithoutConsentIsMissingScope() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(false));

        _enterExisting(existing, h);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        _importOriginal(_originalFrom(h.originalSteps, 1));

        _enterFresh(h, INDEXED, false);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)));

        // The unchanged Bootloader rejects the source approval outright: its digest binds the source chain.
        _initChain(DEST_CHAIN_ID);
        PortableDigestLib.BootloaderPayload memory bp =
            abi.decode(h.originalSteps[0].originalPayload, (PortableDigestLib.BootloaderPayload));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(_ecdsa(addrA)), bp.calls, h.step1InstallApproval);
        assertEq(_evidenceHash(h), h.evidenceHash);
    }

    function testImporterRejectsTamperedAndNonDesignatedSteps() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        _enterExisting(existing, h);

        PortableDigestLib.OriginalStep[] memory bad = _originalAt(h.originalSteps, 1);
        bad[0].claimedHash = bytes32(uint256(bad[0].claimedHash) ^ 1);
        vm.expectRevert(PortableRecoveryModule.DigestMismatch.selector);
        _importOriginal(bad);

        bad = _originalAt(h.originalSteps, 1);
        PortableDigestLib.FramePayload memory f = abi.decode(bad[0].originalPayload, (PortableDigestLib.FramePayload));
        f.action = _single(2, _install(_delegation()));
        bad[0].originalPayload = abi.encode(f);
        vm.expectRevert(PortableRecoveryModule.NonDesignatedUpdate.selector);
        _importOriginal(bad);
        assertEq(_evidenceHash(h), h.evidenceHash);
    }

    /// @notice Reviewed behavior: strict equality between the source and destination update nonces.
    function testStrictLocalEqualityRejectsDivergentSourceNonce() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, STRICT, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        _enterExisting(existing, h);
        PortableDigestLib.OriginalStep[] memory tail = _originalFrom(h.originalSteps, 1);
        assertEq(tail[0].context.priorUpdateNonce, 2);
        assertEq(account.updateNonce(), 1);
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importOriginal(tail);
        assertEq(_evidenceHash(h), h.evidenceHash);

        // Without the source-only transport change the same policy recovers.
        CapturedHistory memory b = _captureSourceHistory(blank, _defaultOpts(true));
        _enterExisting(existing, b);
        _importOriginal(_originalFrom(b.originalSteps, 1));
        _assertRecovered(proxy, b, 1, true);
    }

    /// @notice DIAGNOSTIC CONTROL. Same opt-in bytes, original source context, raw execution evidence, local
    /// equality disabled. V2 and B are recovered, but nothing orders the import: portableSeq stays at 1.
    function testRelaxedEqualityDiagnosticControl() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, RELAXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        _enterExisting(existing, h);
        PortableDigestLib.OriginalStep[] memory tail = _originalFrom(h.originalSteps, 1);
        bytes32 unmodified = keccak256(abi.encode(tail));
        _importOriginal(tail);
        assertEq(keccak256(abi.encode(tail)), unmodified);
        assertEq(h.sourceFinalUpdateNonce, 4);
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 1);
        _assertRecovered(proxy, h, 1, true);
    }

    /// @notice The reviewed test overwrote priorUpdateNonce with the destination nonce. That is a malformed
    /// context: the recomputed source digest no longer matches what the source account verified.
    function testMalformedContextWithDestinationNonce() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, RELAXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        _enterExisting(existing, h);
        PortableDigestLib.OriginalStep[] memory forced = _originalFrom(h.originalSteps, 1);
        forced[0].context.priorUpdateNonce = account.updateNonce();
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importOriginal(forced);
        assertEq(h.originalSteps[1].context.priorUpdateNonce, 2);
        assertEq(_evidenceHash(h), h.evidenceHash);
    }

    /// @notice The missing combination: today's opt-in original signatures, an independent portable sequence
    /// and finalized source transition evidence (with the index attestation, labeled).
    function testOriginalSignaturesWithIndexedTransitionEvidence() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));

        _enterExisting(existing, h);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 1);
        _importOriginal(_originalFrom(h.originalSteps, 1));
        assertEq(h.sourceFinalUpdateNonce, 4);
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(Transition.state(_target(), 3, account.signers()), h.sourceFinalPortableState);
        _assertRecovered(proxy, h, 1, true);

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)));
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        _assertRecovered(proxy, h, 1, true);

        // Baseline history without transport divergence.
        CapturedHistory memory b = _captureSourceHistory(blank, _defaultOpts(true));
        _enterExisting(existing, b);
        _importOriginal(_originalFrom(b.originalSteps, 1));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        _assertRecovered(proxy, b, 1, true);
    }

    /// @notice Today's opt-in bytes commit to the chain scope only. Without an external order they can be
    /// replayed after the account returns to a previous signer list.
    function testTodaysOptInBytesCarryNoOrder() public {
        uint256 blank = vm.snapshotState();
        uint256 sigsOnly = _prepareExistingV1(blank, SIGS_ONLY, false, true);
        uint256 relaxed = _prepareExistingV1(blank, RELAXED, false, true);
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        uint256 strict = _prepareExistingV1(blank, STRICT, false, true);
        uint256 ordered = _prepareExistingV1(blank, SIGNED_ORDER, false, true);
        RoundTrip memory t = _captureRoundTrip(blank, _defaultOpts(true));
        PortableDigestLib.OriginalStep[] memory replay = _originalAt(t.steps, 0);

        uint256[2] memory replayable = [sigsOnly, relaxed];
        for (uint256 i; i < 2; ++i) {
            assertTrue(vm.revertToState(replayable[i]));
            _publish(t.records);
            _importOriginal(t.steps);
            assertEq(_signers(proxy), _listOf(addrA));
            _importOriginal(replay);
            assertEq(_signers(proxy), _listOf(addrB));
        }

        assertTrue(vm.revertToState(idxSnap));
        _publish(t.records);
        _importOriginal(t.steps);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importOriginal(replay);

        assertTrue(vm.revertToState(strict));
        _publish(t.records);
        _importOriginal(t.steps);
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importOriginal(replay);

        // The prospective tag binds the checkpoint into the signed bytes.
        HistoryOptions memory o = _defaultOpts(true);
        o.orderedTag = true;
        RoundTrip memory u = _captureRoundTrip(blank, o);
        assertTrue(vm.revertToState(ordered));
        _publish(u.records);
        _importOriginal(u.steps);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        _importOriginal(_originalAt(u.steps, 0));
    }

    /// @notice PROSPECTIVE extension, separate from reuse of existing signatures: the opt-in tag commits to the
    /// prior portable state. The signatures then order the import, and the evidence needs no index attestation.
    function testOrderedTagExtension() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, SIGNED_ORDER, false, true);
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        HistoryOptions memory o = _divergentOpts(true);
        o.orderedTag = true;
        CapturedHistory memory h = _captureSourceHistory(blank, o);
        CapturedHistory memory plain = _captureSourceHistory(blank, _divergentOpts(true));
        // Same number of signing actions. Different signed bytes.
        assertEq(h.originalSignatures, plain.originalSignatures);
        assertNotEq(h.originalSteps[1].claimedHash, plain.originalSteps[1].claimedHash);

        _enterExisting(existing, plain);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        _importOriginal(_originalFrom(plain.originalSteps, 1));

        _enterExisting(idxSnap, h);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        _importOriginal(_originalFrom(h.originalSteps, 1));

        _enterExisting(existing, h);
        _importOriginal(_originalFrom(h.originalSteps, 1));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.updateNonce(), 3);
        _assertRecovered(proxy, h, 1, true);

        _enterFresh(h, SIGNED_ORDER, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        _assertRecovered(proxy, h, 1, true);
    }

    function testAllowlistScope() public {
        uint256 blank = vm.snapshotState();
        HistoryOptions memory o = _divergentOpts(true);
        o.allowedChainIds = new uint256[](2);
        (o.allowedChainIds[0], o.allowedChainIds[1]) = (SOURCE_CHAIN_ID, DEST_CHAIN_ID);
        CapturedHistory memory h = _captureSourceHistory(blank, o);

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)));
        _assertRecovered(proxy, h, 1, true);

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps)));
        _assertRecovered(proxy, h, 1, true);

        _enterFreshOn(h, INDEXED, false, THIRD_CHAIN_ID);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)));
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps)));
    }
}

/// @notice Item 2: detached approvals and execution evidence stay independent.
contract DetachedEvidenceTest is PortableScenarios {
    function testSourceOnlyRecordsCannotProveDetachedDigest() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        _enterExisting(existing, h);

        for (uint256 i; i < 3; ++i) {
            bytes32 detached = PortableDigestLib.portableUpdateDigest(h.portableSteps[i].update);
            assertEq(execMock.lookup(SOURCE_CHAIN_ID, proxy, detached).postAuthority, 0);
            assertNotEq(execMock.lookup(SOURCE_CHAIN_ID, proxy, h.records[i].originalDigest).postAuthority, 0);
        }

        PortableDigestLib.PortableStep[] memory bad = _portableFrom(h.portableSteps, 1);
        bad[0].originalDigest = PortableDigestLib.portableUpdateDigest(bad[0].update);
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        _importDetached(bad);

        // A record of a different committed operation does not map to this rotation.
        bad = _portableFrom(h.portableSteps, 1);
        bad[0].originalDigest = h.records[2].originalDigest;
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importDetached(bad);

        _importDetached(_portableFrom(h.portableSteps, 1));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.updateNonce(), 3);
        _assertRecovered(proxy, h, 1, true);
    }

    function testDetachedIndexedRecovery() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(false));

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps)));
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        _assertRecovered(proxy, h, 1, true);

        _enterExisting(existing, h);
        _importDetached(_portableFrom(h.portableSteps, 1));
        _assertRecovered(proxy, h, 1, true);
    }

    /// @notice What a source run left behind: the committed records and approvals that never committed.
    struct NotCommitted {
        SourceRecord[] records;
        PortableDigestLib.PortableStep detached;
        PortableDigestLib.OriginalStep[] original;
    }

    /// @notice A signs a change that never reaches the source: as a detached approval and as a Frames transaction.
    function testSignedButUnsubmittedChange() public {
        uint256 blank = vm.snapshotState();
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        uint256 sigsOnly = _prepareExistingV1(blank, SIGS_ONLY, false, true);
        NotCommitted memory n = _captureUnsubmitted(blank);
        _assertNotCommittedRejected(n, idxSnap, sigsOnly);
        assertEq(_signers(proxy), _listOf(addrC));
    }

    /// @notice A migration whose initializer reverts is never included. No record exists.
    function testRevertedMigrationOnSource() public {
        uint256 blank = vm.snapshotState();
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        uint256 sigsOnly = _prepareExistingV1(blank, SIGS_ONLY, false, true);
        NotCommitted memory n = _captureRevertedMigration(blank);
        _assertNotCommittedRejected(n, idxSnap, sigsOnly);
        assertEq(_target(), nextImplementation);
    }

    /// @dev Indexed rejects both forms. Signature-only import applies an intent the source never executed.
    function _assertNotCommittedRejected(NotCommitted memory n, uint256 idxSnap, uint256 sigsOnly) internal {
        assertTrue(vm.revertToState(idxSnap));
        _publish(n.records);
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        _importDetached(_wrap(n.detached));
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        _importOriginal(n.original);
        assertEq(_signers(proxy), _listOf(addrA));
        assertEq(_target(), implementation);

        assertTrue(vm.revertToState(sigsOnly));
        _importOriginal(n.original);
        bytes memory viaOriginal = abi.encode(_signers(proxy), _target());
        assertTrue(vm.revertToState(sigsOnly));
        _importDetached(_wrap(n.detached));
        assertEq(abi.encode(_signers(proxy), _target()), viaOriginal);
    }

    function _sourceV1WithFrames() internal returns (SourceRecord[] memory records) {
        _initChain(SOURCE_CHAIN_ID);
        vm.roll(HOME_BLOCK_STEP1);
        bytes memory setup = _setup(_twoTransports(_aa(), _frames()));
        _direct(_aa(), _frames());
        records = new SourceRecord[](1);
        records[0] = _installRecord(setup);
    }

    function _captureUnsubmitted(uint256 blank) internal returns (NotCommitted memory n) {
        n.records = _sourceV1WithFrames();
        n.detached = _rotation(
            implementation, 1, addrA, addrC, KEY_A, KEY_C, PortableDigestLib.ANY_CHAIN_SCOPE, new uint256[](0)
        );
        (, FrameStep memory frame) = _buildFrameUpdate(
            _single(1, _provenAt(addrC, KEY_C, account.authorityHash())), KEY_A, _defaultOpts(true), 1
        );
        // The hint names the digest the source would have verified. Nothing recorded it.
        n.detached.originalDigest = frame.sigHash;
        n.original = new PortableDigestLib.OriginalStep[](1);
        n.original[0] = frame.original;
        assertTrue(vm.revertToState(blank));
    }

    function _captureRevertedMigration(uint256 blank) internal returns (NotCommitted memory n) {
        n.records = _sourceV1WithFrames();
        // The detached approval is signed before the UserOp is submitted.
        n.detached = _detached(
            _read(),
            1,
            PortableDigestLib.ANY_CHAIN_SCOPE,
            new uint256[](0),
            _one(_portableImplChange(nextImplementation)),
            KEY_A
        );
        bytes memory badChange = _single(1, _code(nextImplementation, _activate(_ecdsa(addrA))));
        PackedUserOperation memory op = _op(proxy, "", _payCallData());
        op.nonce = PortableDigestLib.encodeOptInNonce(PortableDigestLib.ANY_CHAIN_SCOPE, 0);
        bytes32 digest = Transport4337(proxy).validationUpdateHash(ep.getUserOpHash(op), badChange);
        bytes memory sig = _sig(KEY_A, digest);
        op.signature = abi.encodePacked(bytes4("BL01"), uint32(badChange.length), badChange, sig);
        n.detached.originalDigest = digest;
        n.original = new PortableDigestLib.OriginalStep[](1);
        n.original[0] = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.USEROP_VALIDATION_UPDATE,
            claimedHash: digest,
            originalPayload: abi.encode(PortableDigestLib.UserOpPayload(EP, op)),
            context: _context(_read(), _defaultOpts(true)),
            proofs: sig,
            postAuthorityHash: bytes32(0)
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(AccountAuth.AlreadyInitialized.selector)
            )
        );
        _handle(op);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(paymentBox.payments(), 0);
        assertTrue(vm.revertToState(blank));
    }

    /// @notice The update committed in validation and the application reverted. The record exists because the
    /// fixture observed the implementation change, the consumed EntryPoint nonce and the receipt order.
    function testCommittedValidationUpdateThenApplicationRevert() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        uint256 home = _prepareExistingV1(blank, HOME, false, true);
        HistoryOptions memory o = _divergentOpts(true);
        o.step3RevertApp = true;
        CapturedHistory memory h = _captureSourceHistory(blank, o);
        assertTrue(h.step3UpdateCommittedBeforeApp);
        assertFalse(h.step3AppSucceeded);
        assertEq(h.sourcePayments, 0);

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)));
        _assertRecovered(proxy, h, 0, true);

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps)));
        _assertRecovered(proxy, h, 0, true);

        _enterExisting(existing, h);
        _importOriginal(_originalFrom(h.originalSteps, 1));
        _assertRecovered(proxy, h, 0, true);

        _enterExisting(existing, h);
        _importDetached(_portableFrom(h.portableSteps, 1));
        _assertRecovered(proxy, h, 0, true);

        _enterExisting(home, h);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
        _assertRecovered(proxy, h, 0, true);
    }
}

/// @notice Item 3: which address is recovered, and how home-chain sync fits existing accounts.
contract AddressAndHomeSyncTest is PortableScenarios {
    function testZeroAuthorityFollowerAtOriginalAddressUnsupported() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        _initChain(DEST_CHAIN_ID);
        assertEq(issuer.getAddress(_list(_ecdsa(addrA))), h.sourceProxy);
        vm.expectRevert(SignerLib.NoSigners.selector);
        issuer.getAddress(new Signer[](0));
        vm.expectRevert(SignerLib.NoSigners.selector);
        issuer.create(new Signer[](0));

        Signer[] memory sentinel = _list(Signer(new NoAuthorityVerifier(), hex"00"));
        assertNotEq(issuer.getAddress(sentinel), h.sourceProxy);
        assertNotEq(issuer.getAddress(_list(_ecdsa(addrB))), h.sourceProxy);
        // The sentinel leaves nobody with authority, permanently, at a different address.
        address dead = issuer.create(sentinel);
        bytes[] memory mig = _migration(nextImplementation, _activate(_ecdsa(addrB)));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        Bootloader(dead)
            .executeWithSignature(address(this), mig, _sig(KEY_B, _bootHash(dead, address(this), sentinel, 0, mig)));
    }

    /// @notice Separate-address authority-sync control, with two successive syncs from one configuration.
    function testFollowerIsSeparateAddressControl() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        _initChain(DEST_CHAIN_ID);
        (address follower,) = _deployFollower();
        assertNotEq(follower, h.sourceProxy);
        assertEq(ZeroAuthorityFollower(payable(follower)).signers().length, 0);
        vm.expectRevert(ZeroAuthorityFollower.NoLocalAuthority.selector);
        AccountModular(payable(follower)).execute(BASIC, "");

        _publishHome(h.afterStep2, HOME_BLOCK_STEP2, true);
        ZeroAuthorityFollower(payable(follower)).syncFromHome(_homeProof(h.afterStep2, HOME_BLOCK_STEP2, true));
        assertEq(_signers(follower), _listOf(addrB));
        assertEq(_implOf(follower), implementation);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        PortableRecoveryModule(follower).syncFromHome(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
        assertEq(PortableRecoveryModule(follower).lastSyncedBlock(), HOME_BLOCK_STEP3);
        assertEq(
            AccountModular(payable(follower)).transportFor(PortableRecoveryModule.syncFromHome.selector),
            address(recovery)
        );
        _assertRecovered(follower, h, 1, false);

        // The original address was never deployed. Its pre-funded balance is untouched and out of reach.
        assertEq(proxy.code.length, 0);
        assertEq(proxy.balance, ORIGINAL_FUNDS);
    }

    function testExistingV1PreconfiguredHomeSyncTwice() public {
        uint256 blank = vm.snapshotState();
        uint256 home = _prepareExistingV1(blank, HOME, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(false));
        _enterExisting(home, h);

        _publishHome(h.afterStep2, HOME_BLOCK_STEP2, true);
        _sync(_homeProof(h.afterStep2, HOME_BLOCK_STEP2, true));
        assertEq(_signers(proxy), _listOf(addrB));
        assertEq(_target(), implementation);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
        assertEq(PortableRecoveryModule(proxy).lastSyncedBlock(), HOME_BLOCK_STEP3);
        _assertRecovered(proxy, h, 1, true);
    }

    function testExistingV1WithoutModuleCannotAdopt() public {
        uint256 blank = vm.snapshotState();
        uint256 bare = _prepareExistingV1(blank, HOME, false, false);
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        _enterExisting(bare, h);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccountModular.SelectorUnavailable.selector, PortableRecoveryModule.syncFromHome.selector
            )
        );
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
    }

    /// @notice Signer-only evidence is reported separately: it moves the signer list and nothing else.
    function testSignerOnlyEvidenceLeavesImplementation() public {
        uint256 blank = vm.snapshotState();
        uint256 home = _prepareExistingV1(blank, HOME, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        _enterExisting(home, h);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, false));
        assertEq(_signers(proxy), _listOf(addrB));
        assertEq(_target(), implementation);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3 + 1, true);
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3 + 1, true));
        _assertRecovered(proxy, h, 1, true);

        // On the follower, signers alone leave it without any usable implementation.
        _initChain(DEST_CHAIN_ID);
        (address follower,) = _deployFollower();
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        ZeroAuthorityFollower(payable(follower)).syncFromHome(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, false));
        assertEq(ZeroAuthorityFollower(payable(follower)).signers().length, 1);
        vm.expectRevert(ZeroAuthorityFollower.NoLocalAuthority.selector);
        AccountModular(payable(follower)).execute(BASIC, "");
    }

    /// @notice SIMULATED: home sync at the original address through the Bootloader recovery entry point.
    function testSameAddressHomeSyncOnFreshBootloader() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        _enterFresh(h, HOME, false);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                abi.encodeCall(PortableRecoveryModule.syncFromHome, (_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true)))
            );
        _assertRecovered(proxy, h, 1, true);
    }

    function testStaleOrUntrustedHomeStateRejected() public {
        uint256 blank = vm.snapshotState();
        uint256 home = _prepareExistingV1(blank, HOME, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        _enterExisting(home, h);
        HomeStateProof memory good = _homeProof(h.afterStep3, HOME_BLOCK_STEP3, true);

        HomeStateProof memory bad = _homeProof(h.afterStep3, HOME_BLOCK_STEP3, true);
        bad.homeChainId = THIRD_CHAIN_ID;
        vm.expectRevert(PortableRecoveryModule.UntrustedHome.selector);
        _sync(bad);
        bad = _homeProof(h.afterStep3, HOME_BLOCK_STEP3, true);
        bad.homeAccount = addrC;
        vm.expectRevert(PortableRecoveryModule.UntrustedHome.selector);
        _sync(bad);

        _publishHome(h.afterStep2, HOME_BLOCK_STEP2, true);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3 + 5, false);
        vm.expectRevert(PortableRecoveryModule.UnfinalizedProof.selector);
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3 + 5, true));

        bad = _homeProof(h.afterStep3, HOME_BLOCK_STEP3, true);
        bad.signers = _list(_ecdsa(addrC));
        vm.expectRevert(PortableRecoveryModule.InvalidStateProof.selector);
        _sync(bad);

        // Finalized but superseded home state.
        vm.expectRevert(PortableRecoveryModule.StaleBlockNumber.selector);
        _sync(_homeProof(h.afterStep2, HOME_BLOCK_STEP2, true));

        vm.warp(HOME_TIMESTAMP + 2 hours);
        vm.expectRevert(PortableRecoveryModule.StaleProofTimestamp.selector);
        _sync(good);
        vm.warp(HOME_TIMESTAMP + 30 minutes);

        _sync(good);
        vm.expectRevert(PortableRecoveryModule.StaleBlockNumber.selector);
        _sync(good);
        vm.expectRevert(PortableRecoveryModule.StaleBlockNumber.selector);
        _sync(_homeProof(h.afterStep2, HOME_BLOCK_STEP2, true));
        _assertRecovered(proxy, h, 1, true);
    }
}

/// @notice Item 4: the portable sequencing unit and return to a previous signer list.
contract PortableSequencingTest is PortableScenarios {
    /// @notice Atomic rotation plus migration is one batch of two changes. Per batch: portableSeq 2 while
    /// updateNonce is 3. Per change: portableSeq 3, equal to updateNonce only when no local change intervened.
    function testAtomicCheckpointPerBatchVersusPerChange() public {
        uint256 blank = vm.snapshotState();
        uint256 batch = _prepareExistingV1(blank, SIGS_ONLY, false, true);
        uint256 change = _prepareExistingV1(blank, SIGS_ONLY, true, true);
        uint256 indexedChange = _prepareExistingV1(blank, INDEXED, true, true);
        HistoryOptions memory o = _defaultOpts(true);
        o.atomicStep2And3 = true;
        CapturedHistory memory h = _captureSourceHistory(blank, o);
        o.sourceOnlyTransportChange = true;
        CapturedHistory memory d = _captureSourceHistory(blank, o);
        assertEq(h.sourceFinalUpdateNonce, 3);
        assertEq(d.sourceFinalUpdateNonce, 4);

        bytes32 scope = PortableDigestLib.ANY_CHAIN_SCOPE;
        uint256[] memory none = new uint256[](0);

        _enterExisting(batch, h);
        _importDetached(_portableFrom(h.portableSteps, 1));
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 2);
        _assertRecovered(proxy, h, 0, true);
        uint256 checkpoint = vm.snapshotState();
        // The next update from this checkpoint, B -> C, is signed per batch at 2.
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importDetached(_wrap(_rotation(nextImplementation, 3, addrB, addrC, KEY_B, KEY_C, scope, none)));
        _importDetached(_wrap(_rotation(nextImplementation, 2, addrB, addrC, KEY_B, KEY_C, scope, none)));
        assertEq(_signers(proxy), _listOf(addrC));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.updateNonce(), 4);
        assertTrue(vm.revertToStateAndDelete(checkpoint));

        _enterExisting(change, h);
        _importDetached(_portableFrom(h.portableSteps, 1));
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importDetached(_wrap(_rotation(nextImplementation, 2, addrB, addrC, KEY_B, KEY_C, scope, none)));
        _importDetached(_wrap(_rotation(nextImplementation, 3, addrB, addrC, KEY_B, KEY_C, scope, none)));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 4);
        assertEq(account.updateNonce(), 4);

        // With evidence, per change: the observed change count matches the destination and the source nonce
        // only without the local change (3 = 3). With it, the source nonce is 4.
        _enterExisting(indexedChange, d);
        _importOriginal(_originalFrom(d.originalSteps, 1));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.updateNonce(), 3);
        assertEq(execMock.lookup(SOURCE_CHAIN_ID, proxy, d.records[1].originalDigest).changes, 3);
        assertNotEq(d.sourceFinalUpdateNonce, PortableRecoveryModule(proxy).portableSeq());
        _assertRecovered(proxy, d, 0, true);

        _enterFresh(h, INDEXED, false);
        BootloaderRecoveryProto(proxy)
            .recoverVia(abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps)));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 2);
        assertEq(account.updateNonce(), 3);
        _assertRecovered(proxy, h, 0, true);
    }

    function testReturnToPriorSignerListDetached() public {
        uint256 blank = vm.snapshotState();
        uint256 priorOnly = _prepareExistingV1(blank, PRIOR_ONLY, false, true);
        uint256 withSeq = _prepareExistingV1(blank, SIGS_ONLY, false, true);
        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listB = _list(_ecdsa(addrB));
        bytes32 scope = PortableDigestLib.ANY_CHAIN_SCOPE;
        uint256[] memory none = new uint256[](0);

        // Prior-configuration-only approvals (no sequence): A -> B, then B -> A.
        assertTrue(vm.revertToState(priorOnly));
        PortableDigestLib.PortableStep memory abNoSeq = _priorOnly(listA, listB, KEY_A, KEY_B, scope, none);
        PortableDigestLib.PortableStep memory baNoSeq = _priorOnly(listB, listA, KEY_B, KEY_A, scope, none);
        _importDetached(_wrap(abNoSeq));
        _importDetached(_wrap(baNoSeq));
        assertEq(_signers(proxy), _listOf(addrA));
        _importDetached(_wrap(abNoSeq));
        assertEq(_signers(proxy), _listOf(addrB));

        assertTrue(vm.revertToState(withSeq));
        PortableDigestLib.PortableStep memory ab = _rotation(implementation, 1, addrA, addrB, KEY_A, KEY_B, scope, none);
        _importDetached(_wrap(ab));
        _importDetached(_wrap(_rotation(implementation, 2, addrB, addrA, KEY_B, KEY_A, scope, none)));
        assertEq(_signers(proxy), _listOf(addrA));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importDetached(_wrap(ab));
        assertEq(_signers(proxy), _listOf(addrA));
    }

    function _priorOnly(
        Signer[] memory from,
        Signer[] memory to,
        uint256 signerKey,
        uint256 incomingKey,
        bytes32 scope,
        uint256[] memory none
    ) internal view returns (PortableDigestLib.PortableStep memory step) {
        PortableDigestLib.PortableUpdate memory u = PortableDigestLib.PortableUpdate({
            account: proxy,
            priorState: Transition.config(implementation, from),
            portableSeq: 0,
            chainScope: scope,
            sourceChainId: SOURCE_CHAIN_ID,
            changes: _one(_portableSignersChange(implementation, 0, from, to, _keysFor(incomingKey), scope, true))
        });
        step.update = u;
        step.signatures = _sig(signerKey, PortableDigestLib.portableUpdateDigest(u));
        step.allowedChainIds = none;
    }
}

/// @notice Duplicate, skipped and conflicting histories, and a leaked retired key.
contract PortableAdversarialTest is PortableScenarios {
    function testDuplicateAndSkippedUpdates() public {
        uint256 blank = vm.snapshotState();
        uint256 existing = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        _enterExisting(existing, h);

        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importOriginal(_originalAt(h.originalSteps, 2));
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importDetached(_portableAt(h.portableSteps, 2));

        _importDetached(_portableAt(h.portableSteps, 1));
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importDetached(_portableAt(h.portableSteps, 1));
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importOriginal(_originalAt(h.originalSteps, 1));
        // Original and detached imports share one sequence and one evidence index.
        _importOriginal(_originalAt(h.originalSteps, 2));
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importOriginal(_originalAt(h.originalSteps, 2));
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        _assertRecovered(proxy, h, 1, true);
    }

    /// @notice A leaked A signs a conflicting A -> C import. Execution evidence stops the forged import.
    function testLeakedKeyForgedImport() public {
        uint256 blank = vm.snapshotState();
        uint256 sigsOnly = _prepareExistingV1(blank, SIGS_ONLY, false, true);
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));

        _enterExisting(sigsOnly, h);
        PortableDigestLib.PortableStep memory forged =
            _rotation(h.sourceV1, 1, addrA, addrC, KEY_A, KEY_C, PortableDigestLib.ANY_CHAIN_SCOPE, new uint256[](0));
        _importDetached(_wrap(forged));
        assertEq(_signers(proxy), _listOf(addrC));
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        _importDetached(_portableFrom(h.portableSteps, 1));

        _enterExisting(idxSnap, h);
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        _importDetached(_wrap(forged));
        forged.originalDigest = h.records[1].originalDigest;
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importDetached(_wrap(forged));
        _importDetached(_portableFrom(h.portableSteps, 1));
        _assertRecovered(proxy, h, 1, true);

        _initChain(DEST_CHAIN_ID);
        (address follower,) = _deployFollower();
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        HomeStateProof memory fake = _homeProof(h.afterStep3, HOME_BLOCK_STEP3, true);
        fake.signers = _list(_ecdsa(addrC));
        vm.expectRevert(PortableRecoveryModule.InvalidStateProof.selector);
        ZeroAuthorityFollower(payable(follower)).syncFromHome(fake);
        ZeroAuthorityFollower(payable(follower)).syncFromHome(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
        _assertRecovered(follower, h, 1, false);
    }

    /// @notice UNSUPPORTED: on a fresh destination at the original address, [A] is live on the unchanged
    /// Bootloader. A leaked A acts first and no importer runs. Evidence does not help.
    function testLeakedKeyStillLiveOnFreshDestination() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));
        PortableRecoveryModule.Policy[2] memory policies = [INDEXED, HOME];
        for (uint256 i; i < 2; ++i) {
            _enterFresh(h, policies[i], false);
            _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
            _leakedATakesFreshProxy();
            bytes memory inner = policies[i] == HOME
                ? abi.encodeCall(
                    PortableRecoveryModule.syncFromHome, (_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true))
                )
                : abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps));
            vm.expectRevert(
                abi.encodeWithSelector(
                    AccountModular.SelectorUnavailable.selector, BootloaderRecoveryProto.recoverVia.selector
                )
            );
            BootloaderRecoveryProto(proxy).recoverVia(inner);
            _assertCControlsFunds();
        }
    }

    /// @notice UNSUPPORTED: on an existing destination, A is still the active signer until recovery lands.
    function testLeakedKeyStillLiveOnExistingDestination() public {
        uint256 blank = vm.snapshotState();
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        uint256 home = _prepareExistingV1(blank, HOME, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));

        _enterExisting(idxSnap, h);
        _signed(_single(account.updateNonce(), _proven(addrC, KEY_C)), KEY_A);
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importDetached(_portableFrom(h.portableSteps, 1));
        _assertCControlsFunds();

        // Home state is authoritative: a later sync undoes A's rotation...
        _enterExisting(home, h);
        _signed(_single(account.updateNonce(), _proven(addrC, KEY_C)), KEY_A);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
        _assertRecovered(proxy, h, 1, true);
        // ...unless A removes the module first.
        _enterExisting(home, h);
        _signed(_single(account.updateNonce(), _remove(address(recovery))), KEY_A);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccountModular.SelectorUnavailable.selector, PortableRecoveryModule.syncFromHome.selector
            )
        );
        _sync(_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true));
    }

    /// @notice A destination that changed its own portable state (while A was live) conflicts with the source.
    function testConflictingDestinationHistory() public {
        uint256 blank = vm.snapshotState();
        _prepareExistingV1(blank, INDEXED, false, true);
        _signed(_single(account.updateNonce(), _code(nextImplementation, "")), KEY_A);
        uint256 diverged = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));
        _enterExisting(diverged, h);
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importOriginal(_originalFrom(h.originalSteps, 1));
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        _importDetached(_portableFrom(h.portableSteps, 1));
    }

    /// @dev Leaked A through the unchanged Bootloader path: C in, then V1 without any recovery route.
    function _leakedATakesFreshProxy() internal {
        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listC = _list(_ecdsa(addrC));
        bytes[] memory proofs =
            _proofs(_raw(KEY_C, _proofDigest(keccak256(abi.encode(address(core), uint256(0), listA)), _ecdsa(addrC))));
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(Bootloader.setSigners, (listC, proofs));
        AccountModular.Transport[] memory local = new AccountModular.Transport[](1);
        local[0] = _aa();
        calls[1] = abi.encodeCall(
            Bootloader.migrate,
            (implementation, abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(listC)), local)))
        );
        bytes memory sig = _sig(KEY_A, _bootHash(proxy, ATTACKER, listA, 0, calls));
        vm.prank(ATTACKER);
        Bootloader(proxy).executeWithSignature(ATTACKER, calls, sig);
        assertEq(_signers(proxy), _listOf(addrC));
    }

    function _assertCControlsFunds() internal {
        uint256 before = RECIPIENT.balance;
        PackedUserOperation memory op = _op(proxy, "", _spendCallData());
        op.signature = _sig(KEY_C, _executionHash(op, account.authorityHash()));
        _receipt(op, true);
        assertEq(RECIPIENT.balance, before + SPEND);
    }
}

/// @notice Item 4: exact bytes passed to the proxy, gas, mock lookups and deployment, regenerated.
contract PortableMeasurementTest is PortableScenarios {
    function testMeasureRecoveryPaths() public {
        uint256 blank = vm.snapshotState();
        uint256 idxSnap = _prepareExistingV1(blank, INDEXED, false, true);
        uint256 ordered = _prepareExistingV1(blank, SIGNED_ORDER, false, true);
        uint256 home = _prepareExistingV1(blank, HOME, false, true);
        CapturedHistory memory h = _captureSourceHistory(blank, _divergentOpts(true));
        HistoryOptions memory o = _divergentOpts(true);
        o.orderedTag = true;
        CapturedHistory memory s = _captureSourceHistory(blank, o);
        console2.log("SIGNING original_ops", h.originalSignatures);
        console2.log("SIGNING local_ops", h.localSignatures);
        console2.log("SIGNING detached_extra_full", h.detachedSignatures);
        console2.log("SIGNING ordered_tag_original_ops", s.originalSignatures);

        uint256 createGas = _enterFresh(h, INDEXED, false);
        console2.log("DEPLOY fresh_proxy_create_gas", createGas);
        _measure(
            "A1_original_indexed_fresh",
            proxy,
            _recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (h.originalSteps)))
        );
        _assertRecovered(proxy, h, 1, true);

        _enterExisting(idxSnap, h);
        _measure(
            "A1_original_indexed_existing",
            proxy,
            abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (_originalFrom(h.originalSteps, 1)))
        );
        _assertRecovered(proxy, h, 1, true);

        _enterFresh(s, SIGNED_ORDER, false);
        _measure(
            "A1_ordered_tag_fresh",
            proxy,
            _recoverVia(abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (s.originalSteps)))
        );
        _assertRecovered(proxy, s, 1, true);

        _enterExisting(ordered, s);
        _measure(
            "A1_ordered_tag_existing",
            proxy,
            abi.encodeCall(PortableRecoveryModule.importOriginalHistory, (_originalFrom(s.originalSteps, 1)))
        );
        _assertRecovered(proxy, s, 1, true);

        _enterFresh(h, INDEXED, false);
        _measure(
            "A2_detached_indexed_fresh",
            proxy,
            _recoverVia(abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (h.portableSteps)))
        );
        _assertRecovered(proxy, h, 1, true);

        _enterExisting(idxSnap, h);
        _measure(
            "A2_detached_indexed_existing",
            proxy,
            abi.encodeCall(PortableRecoveryModule.importPortableUpdates, (_portableFrom(h.portableSteps, 1)))
        );
        _assertRecovered(proxy, h, 1, true);

        _enterExisting(home, h);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _measure(
            "A3_home_existing_signers_only",
            proxy,
            abi.encodeCall(PortableRecoveryModule.syncFromHome, (_homeProof(h.afterStep3, HOME_BLOCK_STEP3, false)))
        );
        assertEq(_target(), implementation);

        _enterExisting(home, h);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _measure(
            "A3_home_existing_full",
            proxy,
            abi.encodeCall(PortableRecoveryModule.syncFromHome, (_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true)))
        );
        _assertRecovered(proxy, h, 1, true);

        _enterFresh(h, HOME, false);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _measure(
            "A3_home_fresh_original_address_full",
            proxy,
            _recoverVia(
                abi.encodeCall(PortableRecoveryModule.syncFromHome, (_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true)))
            )
        );
        _assertRecovered(proxy, h, 1, true);

        _initChain(DEST_CHAIN_ID);
        (address follower, uint256 deployGas) = _deployFollower();
        console2.log("DEPLOY follower_logic_and_proxy_gas", deployGas);
        _publishHome(h.afterStep3, HOME_BLOCK_STEP3, true);
        _measure(
            "A3_follower_separate_address_full",
            follower,
            abi.encodeCall(ZeroAuthorityFollower.syncFromHome, (_homeProof(h.afterStep3, HOME_BLOCK_STEP3, true)))
        );
        _assertRecovered(follower, h, 1, false);

        uint256 before = gasleft();
        _newModule(INDEXED, false, 0);
        console2.log("DEPLOY recovery_module_gas_per_account_per_chain", before - gasleft());
    }
}
