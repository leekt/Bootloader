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
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {PortableHistoryBase} from "./helpers/PortableHistoryBase.sol";
import {
    BootloaderRecoveryProto,
    MockExecutionProofVerifier,
    MockStateProofVerifier,
    NoAuthorityVerifier,
    PortableDigestLib,
    PortableRecoveryModule,
    ZeroAuthorityFollower
} from "./helpers/PortableUpdatePrototypes.sol";

/// @notice Approach 1: Original signed history (unmodified payloads vs explicit opt-in inside original payloads).
contract PortableHistoryAndApproach1Test is PortableHistoryBase {
    function testCanonicalSourceHistoryAndFrameSigHashDiffersFromTxId() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));

        // Step 1: installation approval and UserOp signature are distinct authorizations.
        assertNotEq(keccak256(h.step1InstallApproval), keccak256(h.step1UserOpSignature));

        // Step 2: Frames sig_hash differs from RPC transaction ID; proof verifies ONLY against sig_hash.
        assertNotEq(h.step2FrameSigHash, h.step2FrameTxId);
        bytes memory frameProof = h.originalSteps[1].proofs;
        uint8 v = uint8(frameProof[0]) + 27;
        bytes32 r;
        bytes32 s;
        assembly ("memory-safe") {
            let p := add(frameProof, 33)
            r := mload(p)
            s := mload(add(p, 32))
        }
        (address recSigHash, ECDSA.RecoverError errSig,) = ECDSA.tryRecover(h.step2FrameSigHash, v, r, s);
        assertEq(uint256(errSig), uint256(ECDSA.RecoverError.NoError));
        assertEq(recSigHash, addrA);
        (address recTxId,,) = ECDSA.tryRecover(h.step2FrameTxId, v, r, s);
        assertNotEq(recTxId, addrA);

        // Step 3: update committed in validation BEFORE payment; payment succeeded once.
        assertTrue(h.step3UpdateCommittedBeforeApp);
        assertTrue(h.step3AppSucceeded);
        assertEq(h.sourcePayments, 1);
        assertEq(h.sourcePaymentTotal, PAYMENT_AMOUNT);
        assertEq(h.sourceMarkerHits, 1);
        assertEq(h.sourceFinalUpdateNonce, 3);
    }

    function testUnmodifiedPayloadsRejectedForMissingCrossChainScopeAndNonDesignatedCalls() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));

        // 1. Unmodified Bootloader on destination rejects source-chain Step 1 approval (chainId mismatch).
        _initChain(DEST_CHAIN_ID);
        PortableDigestLib.BootloaderPayload memory bp =
            abi.decode(h.originalSteps[0].originalPayload, (PortableDigestLib.BootloaderPayload));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(_ecdsa(addrA)), bp.calls, h.step1InstallApproval);
        assertEq(proxy.code.length, 0);

        // 2. Approach 1 importer decodes & verifies signature, then rejects unmodified payloads at Stage 3 (no scope).
        assertTrue(vm.revertToState(blank));
        MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importOriginalHistory,
                    (h.originalSteps, true, address(execOracle), true, _destLocalTransports())
                )
            );
        // Same rejection on an existing V1 account starting from checkpoint Step 2 (unmodified Frames tx lacks scope).
        assertTrue(vm.revertToState(blank));
        (execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        PortableDigestLib.OriginalStep[] memory tail = _sliceOriginalFrom1(h.originalSteps);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(tail, true, address(execOracle), true, _destLocalTransports());

        // 3. Tampered claimedHash fails Stage 2 (DigestMismatch).
        tail[0].claimedHash = bytes32(uint256(tail[0].claimedHash) ^ 1);
        vm.expectRevert(PortableRecoveryModule.DigestMismatch.selector);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(tail, true, address(execOracle), true, _destLocalTransports());

        // 4. Non-designated call (e.g., installTransport inside executeUpdates) fails Stage 1 (NonDesignatedUpdate).
        PortableDigestLib.OriginalStep[] memory bad = new PortableDigestLib.OriginalStep[](1);
        bad[0] = tail[0];
        PortableDigestLib.FramePayload memory f = abi.decode(bad[0].originalPayload, (PortableDigestLib.FramePayload));
        f.action = _single(1, _install(_delegation()));
        bad[0].originalPayload = abi.encode(f);
        vm.expectRevert(PortableRecoveryModule.NonDesignatedUpdate.selector);
        PortableRecoveryModule(proxy).importOriginalHistory(bad, false, address(0), true, _destLocalTransports());
    }

    function testApproach1OptInFreshChainRecovery() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));
        MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);

        // Recover fresh chain using ONLY captured opt-in original history (0 extra signatures, no access to KEY_A).
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importOriginalHistory,
                    (h.originalSteps, true, address(execOracle), true, _destLocalTransports())
                )
            );

        // Destination performed local setup (ERC-4337 only) and did NOT replay source initData (no Frames module).
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        assertEq(account.updateNonce(), 3);

        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
    }

    function testApproach1OptInPartialV1Recovery() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));
        (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);

        // Start from matching checkpoint (Step 2: A->B, Step 3: V1->V2); Step 1 is skipped.
        PortableDigestLib.OriginalStep[] memory tail = _sliceOriginalFrom1(h.originalSteps);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(tail, true, address(execOracle), true, _destLocalTransports());

        assertEq(account.updateNonce(), 3);
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
    }

    function testApproach1AllowlistScopeRejectsOutOfScopeChain() public {
        uint256 blank = vm.snapshotState();
        uint256[] memory allowlist = new uint256[](2);
        allowlist[0] = SOURCE_CHAIN_ID;
        allowlist[1] = DEST_CHAIN_ID;

        HistoryOptions memory opts;
        opts.optIn = true;
        opts.allowedChainIds = allowlist;
        opts.chainScope = PortableDigestLib.chainAllowlistScope(allowlist);

        CapturedHistory memory h = _captureSourceHistory(blank, opts);

        // Succeeds on allowed DEST_CHAIN_ID (8453).
        MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importOriginalHistory,
                    (h.originalSteps, true, address(execOracle), true, _destLocalTransports())
                )
            );
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);

        // Rejected on THIRD_CHAIN_ID (10), which is outside the signed chain allowlist.
        assertTrue(vm.revertToState(blank));
        execOracle = _prepareFreshDest(h, THIRD_CHAIN_ID);
        vm.expectRevert(PortableRecoveryModule.MissingCrossChainScope.selector);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importOriginalHistory,
                    (h.originalSteps, true, address(execOracle), true, _destLocalTransports())
                )
            );
    }
}

/// @notice Approach 2: Transport-independent portable update digest (fresh, partial V1, atomic rotation+migration).
contract PortableDigestApproach2Test is PortableHistoryBase {
    function testApproach2FreshChainRecovery() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);

        // 3 extra portable signatures at signing time across the 3-step history (+1 portable key proof for B at Step 2).
        assertEq(h.portableSteps.length, 3);

        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importPortableUpdates,
                    (h.portableSteps, true, address(execOracle), false, _destLocalTransports())
                )
            );

        assertEq(account.updateNonce(), 3);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
    }

    function testApproach2PartialV1Recovery() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));
        (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);

        PortableDigestLib.PortableStep[] memory tail = _slicePortableFrom1(h.portableSteps);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(tail, true, address(execOracle), false, _destLocalTransports());

        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(account.updateNonce(), 3);
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
    }

    function testApproach2AtomicRotationPlusMigration() public {
        uint256 blank = vm.snapshotState();
        HistoryOptions memory opts = _defaultOpts(true);
        opts.atomicStep2And3 = true;
        CapturedHistory memory h = _captureSourceHistory(blank, opts);

        // Fresh chain recovery with atomic [SET_SIGNERS([B]), SET_IMPLEMENTATION(V2)] at Step 2.
        MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importPortableUpdates,
                    (h.portableSteps, true, address(execOracle), false, _destLocalTransports())
                )
            );
        // Step 1 (+1 nonce, +1 seq) + Atomic Step 2 (+2 nonce, +1 seq) => updateNonce = 3, portableSeq = 2.
        assertEq(account.updateNonce(), 3);
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 0);

        // Partial existing V1 recovery starting at checkpoint portableSeq = 1 with atomic rotation+migration.
        assertTrue(vm.revertToState(blank));
        (execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        PortableDigestLib.PortableStep[] memory tail = _slicePortableFrom1(h.portableSteps);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(tail, true, address(execOracle), false, _destLocalTransports());
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 2);
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 0);
    }
}

/// @notice Approach 3: Home-chain state proof (zero-authority follower, nonempty initial signer fit, V2 evidence).
contract HomeChainProofApproach3Test is PortableHistoryBase {
    function testApproach3FreshZeroAuthorityFollowerAndSeparateImplEvidence() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));

        _initChain(DEST_CHAIN_ID);
        (address followerProxy,) = _deployZeroAuthorityFollower(h);

        // 1. Follower starts with ZERO active authority (empty signers; neither A nor B can act).
        assertEq(ZeroAuthorityFollower(payable(followerProxy)).signers().length, 0);
        vm.expectRevert(ZeroAuthorityFollower.NoLocalAuthority.selector);
        AccountModular(payable(followerProxy)).execute(BASIC, "");

        // 2. Syncing with proof of B (SIGNER_STORAGE) ALONE updates signers to [B], NOT implementation to V2!
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3SignersOnly, _destLocalTransports());
        Signer[] memory synced = ZeroAuthorityFollower(payable(followerProxy)).signers();
        assertEq(synced.length, 1);
        assertEq(synced[0].key, abi.encodePacked(addrB));
        address implAfterSignersOnly =
            address(uint160(uint256(vm.load(followerProxy, ERC1967Utils.IMPLEMENTATION_SLOT))));
        assertNotEq(implAfterSignersOnly, nextImplementation);

        // 3. Adding separate ERC-1967 implementation proof at higher finalized block resolves V2 & runs local setup.
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3Full, _destLocalTransports());
        _assertRecoveredToV2WithB(followerProxy, h.sourcePayments, 1);
    }

    function testApproach3NonemptyInitialSignerConstraintAndExistingV1Adoption() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));

        _initChain(DEST_CHAIN_ID);
        // 1. Unchanged BootloaderFactory rejects an empty initial signer list.
        vm.expectRevert(SignerLib.NoSigners.selector);
        issuer.getAddress(new Signer[](0));
        vm.expectRevert(SignerLib.NoSigners.selector);
        issuer.create(new Signer[](0));

        // 2. A sentinel NoAuthorityVerifier passes SignerLib.check, gives A zero authority, but bricks Bootloader.
        NoAuthorityVerifier deadVerifier = new NoAuthorityVerifier();
        Signer[] memory sentinel = _list(Signer(deadVerifier, hex"00"));
        address deadProxy = issuer.create(sentinel);
        bytes[] memory mig = _migration(nextImplementation, _activate(_ecdsa(addrB)));
        bytes32 digest = _bootHash(deadProxy, address(this), sentinel, 0, mig);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        Bootloader(deadProxy).executeWithSignature(address(this), mig, _sig(KEY_A, digest));

        // 3. Existing V1 account WITHOUT pre-installed sync module cannot spontaneously adopt home-chain sync after A retires.
        assertTrue(vm.revertToState(blank));
        _prepareExistingV1Dest(h, DEST_CHAIN_ID, false);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccountModular.SelectorUnavailable.selector, PortableRecoveryModule.syncFromHome.selector
            )
        );
        PortableRecoveryModule(proxy).syncFromHome(h.homeProofStep3Full, _destLocalTransports());

        // 4. Existing V1 account WITH pre-installed sync module (configured before A retired) CAN sync directly to V2 + [B].
        assertTrue(vm.revertToState(blank));
        (, MockStateProofVerifier stateOracle) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        vm.prank(proxy);
        PortableRecoveryModule(proxy).configureHomeChain(SOURCE_CHAIN_ID, h.sourceProxy, address(stateOracle));

        PortableRecoveryModule(proxy).syncFromHome(h.homeProofStep3Full, _destLocalTransports());
        assertEq(PortableRecoveryModule(proxy).lastSyncedBlock(), h.homeProofStep3Full.blockNumber);
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
    }

    function testApproach3RejectsUntrustedUnfinalizedStaleAndDecreasingHomeState() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(false));

        _initChain(DEST_CHAIN_ID);
        (address followerProxy, MockStateProofVerifier stateOracle) = _deployZeroAuthorityFollower(h);

        // 1. Untrusted home chain ID reverts.
        PortableDigestLib.HomeStateProof memory bad = _copyHomeProof(h.homeProofStep3Full);
        bad.homeChainId = THIRD_CHAIN_ID;
        vm.expectRevert(PortableRecoveryModule.UntrustedHome.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(bad, _destLocalTransports());

        // 2. Untrusted home account address reverts.
        bad = _copyHomeProof(h.homeProofStep3Full);
        bad.homeAccount = addrC;
        vm.expectRevert(PortableRecoveryModule.UntrustedHome.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(bad, _destLocalTransports());

        // 3. Unfinalized home snapshot reverts.
        stateOracle.recordHomeSnapshot(
            SOURCE_CHAIN_ID,
            h.sourceProxy,
            HOME_BLOCK_STEP3 + 5,
            HOME_TIMESTAMP,
            false,
            _list(_ecdsa(addrB)),
            3,
            nextImplementation,
            nextImplementation.codehash
        );
        bad = _copyHomeProof(h.homeProofStep3Full);
        bad.blockNumber = HOME_BLOCK_STEP3 + 5;
        vm.expectRevert(PortableRecoveryModule.UnfinalizedProof.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(bad, _destLocalTransports());

        // 4. Stale timestamp (> MAX_HOME_PROOF_AGE) reverts.
        vm.warp(HOME_TIMESTAMP + 2 hours);
        vm.expectRevert(PortableRecoveryModule.StaleProofTimestamp.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3Full, _destLocalTransports());

        // 5. Valid sync succeeds at fresh timestamp (keeping sync module routed on V2); equal/older blocks revert!
        AccountModular.Transport[] memory withSync = _twoTransports(_aa(), _recoveryTransport());
        vm.warp(HOME_TIMESTAMP + 30 minutes);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3Full, withSync);

        // Equal block number reverts.
        vm.expectRevert(PortableRecoveryModule.StaleBlockNumber.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3Full, withSync);

        // Older block number (attempting rollback to older state) reverts.
        vm.expectRevert(PortableRecoveryModule.StaleBlockNumber.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep2Only, withSync);
    }
}

/// @notice Sequencing decision: local transport divergence, matching-seq vs bound local state, return to prior signers.
contract PortableSequencingDecisionTest is PortableHistoryBase {
    function testSourceOnlyTransportChangeBreaksUpdateNonceAndOriginalDigest() public {
        uint256 blank = vm.snapshotState();
        HistoryOptions memory opts = _defaultOpts(true);
        opts.sourceOnlyTransportChange = true;

        // Source executes: Step 1 (nonce 1, seq 1) -> Step 1.5 local transport (nonce 2, seq 1)
        //                  -> Step 2 Frames A->B (nonce 3, seq 2) -> Step 3 UserOp V1->V2 (nonce 4, seq 3).
        CapturedHistory memory h = _captureSourceHistory(blank, opts);
        assertEq(h.sourceFinalUpdateNonce, 4);
        assertEq(h.sourceFinalPortableSeq, 3);
        // Trace: source authorityHash changed during local transport install, while portableState did NOT change!
        assertNotEq(h.sourceAfterStep1Auth, h.sourceAfterTransportAuth);
        assertEq(h.sourceAfterStep1PortableState, h.sourceAfterTransportPortableState);

        // Destination (existing V1 with A, no extra transport change): updateNonce = 1, portableSeq = 1.
        (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        bytes32 destAuthBefore = account.authorityHash();
        bytes32 destPortableBefore = PortableDigestLib.portableState(implementation, 1, _list(_ecdsa(addrA)));

        // Trace comparison on both chains before Step 2:
        assertEq(account.updateNonce(), 1); // Source was 2!
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 1); // Source was 1 (MATCHES!).
        assertNotEq(destAuthBefore, h.sourceAfterTransportAuth); // Local authorityHash DIVERGED!
        assertEq(destPortableBefore, h.sourceAfterTransportPortableState); // Portable state MATCHES!

        // 1. Existing updateNonce check (Approach 1) FAILS with SequenceMismatch (source nonce 2 != dest nonce 1).
        PortableDigestLib.OriginalStep[] memory origTail = _sliceOriginalFrom1(h.originalSteps);
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(origTail, true, address(execOracle), true, _destLocalTransports());

        // 2. Even if local nonce check is relaxed (pretending matching portableSeq=1 suffices),
        //    the original Frames digest STILL bound local authorityHash(V1, nonce=2, [A]) != dest authorityHash(V1, nonce=1, [A]):
        //    if you force context.priorUpdateNonce = dest's 1, Stage 2 recomputes a DIFFERENT digest and REVERTS!
        PortableDigestLib.OriginalStep[] memory forcedDestNonce = _sliceOriginalFrom1(h.originalSteps);
        forcedDestNonce[0].context.priorUpdateNonce = 1;
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(forcedDestNonce, true, address(execOracle), false, _destLocalTransports());

        // 3. Approach 2 (separate portableSeq + priorPortableState) SUCCEEDS cleanly despite local nonce divergence!
        PortableDigestLib.PortableStep[] memory portTail = _slicePortableFrom1(h.portableSteps);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(portTail, true, address(execOracle), false, _destLocalTransports());

        // Post-recovery trace: local nonces legitimately differ (source 4 vs dest 3), while portableSeq (3) and portableState MATCH!
        assertEq(account.updateNonce(), 3);
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(
            PortableDigestLib.portableState(_target(), PortableRecoveryModule(proxy).portableSeq(), account.signers()),
            h.sourceAfterStep3PortableState
        );
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
    }

    function testReturnToPriorSignerListBreaksPriorStateOnlyButPassesWithPortableSeq() public {
        uint256 blank = vm.snapshotState();
        _initChain(SOURCE_CHAIN_ID);
        _direct(_aa(), _recoveryTransport());

        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listB = _list(_ecdsa(addrB));
        uint256[] memory emptyAllowlist = new uint256[](0);

        // Build two updates in prior-state-ONLY mode (no sequence): A -> B, then B -> A.
        uint256[] memory inB = new uint256[](1);
        inB[0] = KEY_B;
        PortableDigestLib.PortableChange[] memory cABNoSeq = new PortableDigestLib.PortableChange[](1);
        cABNoSeq[0] =
            _portableSignersChange(implementation, 0, listA, listB, inB, PortableDigestLib.ANY_CHAIN_SCOPE, true);
        (PortableDigestLib.PortableStep memory stepABNoSeq,) = _buildPortableStep(
            implementation,
            0,
            listA,
            PortableDigestLib.ANY_CHAIN_SCOPE,
            emptyAllowlist,
            cABNoSeq,
            KEY_A,
            bytes32(0),
            true
        );

        uint256[] memory inA = new uint256[](1);
        inA[0] = KEY_A;
        PortableDigestLib.PortableChange[] memory cBANoSeq = new PortableDigestLib.PortableChange[](1);
        cBANoSeq[0] =
            _portableSignersChange(implementation, 0, listB, listA, inA, PortableDigestLib.ANY_CHAIN_SCOPE, true);
        (PortableDigestLib.PortableStep memory stepBANoSeq,) = _buildPortableStep(
            implementation,
            0,
            listB,
            PortableDigestLib.ANY_CHAIN_SCOPE,
            emptyAllowlist,
            cBANoSeq,
            KEY_B,
            bytes32(0),
            true
        );

        // Also build the same A -> B -> A round-trip WITH separate portableSeq (1 -> 2 -> 3).
        PortableDigestLib.PortableChange[] memory cABSeq = new PortableDigestLib.PortableChange[](1);
        cABSeq[0] =
            _portableSignersChange(implementation, 1, listA, listB, inB, PortableDigestLib.ANY_CHAIN_SCOPE, false);
        (PortableDigestLib.PortableStep memory stepABSeq,) = _buildPortableStep(
            implementation,
            1,
            listA,
            PortableDigestLib.ANY_CHAIN_SCOPE,
            emptyAllowlist,
            cABSeq,
            KEY_A,
            bytes32(0),
            false
        );

        PortableDigestLib.PortableChange[] memory cBASeq = new PortableDigestLib.PortableChange[](1);
        cBASeq[0] =
            _portableSignersChange(implementation, 2, listB, listA, inA, PortableDigestLib.ANY_CHAIN_SCOPE, false);
        (PortableDigestLib.PortableStep memory stepBASeq,) = _buildPortableStep(
            implementation,
            2,
            listB,
            PortableDigestLib.ANY_CHAIN_SCOPE,
            emptyAllowlist,
            cBASeq,
            KEY_B,
            bytes32(0),
            false
        );

        // --- Test 1: Prior-state-ONLY mode is VULNERABLE to replay after returning to [A]! ---
        assertTrue(vm.revertToState(blank));
        _initChain(DEST_CHAIN_ID);
        _direct(_aa(), _recoveryTransport());

        PortableDigestLib.PortableStep[] memory one = new PortableDigestLib.PortableStep[](1);
        one[0] = stepABNoSeq;
        PortableRecoveryModule(proxy).importPortableUpdates(one, false, address(0), true, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listB));

        one[0] = stepBANoSeq;
        PortableRecoveryModule(proxy).importPortableUpdates(one, false, address(0), true, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listA));

        // Attacker replays the OLD A -> B update after returning to [A]: SUCCEEDS without a sequence number!
        one[0] = stepABNoSeq;
        PortableRecoveryModule(proxy).importPortableUpdates(one, false, address(0), true, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listB));

        // --- Test 2: Separate portableSeq + priorPortableState BLOCKS replay after returning to [A]! ---
        assertTrue(vm.revertToState(blank));
        _initChain(DEST_CHAIN_ID);
        _direct(_aa(), _recoveryTransport());
        vm.prank(proxy);
        PortableRecoveryModule(proxy).setInitialPortableSeq(1);

        one[0] = stepABSeq;
        PortableRecoveryModule(proxy).importPortableUpdates(one, false, address(0), false, _destLocalTransports());
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 2);
        assertEq(abi.encode(account.signers()), abi.encode(listB));

        one[0] = stepBASeq;
        PortableRecoveryModule(proxy).importPortableUpdates(one, false, address(0), false, _destLocalTransports());
        assertEq(PortableRecoveryModule(proxy).portableSeq(), 3);
        assertEq(abi.encode(account.signers()), abi.encode(listA));

        // Replaying old A -> B update (portableSeq = 1) REVERTS because portableSeq is now 3!
        one[0] = stepABSeq;
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        PortableRecoveryModule(proxy).importPortableUpdates(one, false, address(0), false, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listA));
    }
}

/// @notice Negative/adversarial cases, edge cases, and exact deterministic cost measurements.
contract PortableAdversarialAndEdgeCasesTest is PortableHistoryBase {
    function testDuplicateAndSkippedUpdatesRevert() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));
        (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);

        // 1. Skipped update: jumping directly to Step 3 (V1->V2 signed by B) while still at [A] reverts (Approach 1 & 2).
        PortableDigestLib.OriginalStep[] memory skipOrig = new PortableDigestLib.OriginalStep[](1);
        skipOrig[0] = h.originalSteps[2];
        vm.expectRevert(PortableRecoveryModule.StateMismatch.selector);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(skipOrig, true, address(execOracle), true, _destLocalTransports());

        PortableDigestLib.PortableStep[] memory skipPort = new PortableDigestLib.PortableStep[](1);
        skipPort[0] = h.portableSteps[2];
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(skipPort, true, address(execOracle), false, _destLocalTransports());

        // 2. Apply Step 2 once, then re-submitting Step 2 (duplicate) reverts (Approach 2).
        PortableDigestLib.PortableStep[] memory step2Port = new PortableDigestLib.PortableStep[](1);
        step2Port[0] = h.portableSteps[1];
        PortableRecoveryModule(proxy)
            .importPortableUpdates(step2Port, true, address(execOracle), false, _destLocalTransports());
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(step2Port, true, address(execOracle), false, _destLocalTransports());
    }

    function testConflictingUpdateFromLeakedKeyA() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));

        // Leaked key A signs a conflicting portable update A -> C at portableSeq = 1 (never finalized on source!).
        _initChain(DEST_CHAIN_ID);
        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listC = _list(_ecdsa(addrC));
        uint256[] memory inC = new uint256[](1);
        inC[0] = KEY_C;
        PortableDigestLib.PortableChange[] memory cAC = new PortableDigestLib.PortableChange[](1);
        cAC[0] = _portableSignersChange(implementation, 1, listA, listC, inC, PortableDigestLib.ANY_CHAIN_SCOPE, false);
        (PortableDigestLib.PortableStep memory conflictAC,) = _buildPortableStep(
            implementation, 1, listA, PortableDigestLib.ANY_CHAIN_SCOPE, new uint256[](0), cAC, KEY_A, bytes32(0), false
        );

        PortableDigestLib.PortableStep[] memory attack = new PortableDigestLib.PortableStep[](1);
        attack[0] = conflictAC;

        // 1. UNSUPPORTED SECURITY PROPERTY under signature-only import:
        //    Attacker front-runs with A -> C and locks out the user's legitimate A -> B update!
        assertTrue(vm.revertToState(blank));
        _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        PortableRecoveryModule(proxy).importPortableUpdates(attack, false, address(0), false, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listC));
        // User's legitimate A -> B update now reverts!
        vm.expectRevert(PortableRecoveryModule.SequenceMismatch.selector);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(
                _slicePortableFrom1(h.portableSteps), false, address(0), false, _destLocalTransports()
            );

        // 2. Execution-proven import REJECTS unfinalized conflicting A -> C, allowing user's finalized A -> B to win!
        assertTrue(vm.revertToState(blank));
        (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(attack, true, address(execOracle), false, _destLocalTransports());
        PortableRecoveryModule(proxy)
            .importPortableUpdates(
                _slicePortableFrom1(h.portableSteps), true, address(execOracle), false, _destLocalTransports()
            );
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);

        // 3. Approach 3 zero-authority follower: leaked key A has ZERO authority and cannot forge home proof of C.
        assertTrue(vm.revertToState(blank));
        _initChain(DEST_CHAIN_ID);
        (address followerProxy,) = _deployZeroAuthorityFollower(h);
        PortableDigestLib.HomeStateProof memory fakeC = _copyHomeProof(h.homeProofStep3Full);
        fakeC.signers = listC;
        vm.expectRevert(PortableRecoveryModule.InvalidStateProof.selector);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(fakeC, _destLocalTransports());
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3Full, _destLocalTransports());
        _assertRecoveredToV2WithB(followerProxy, h.sourcePayments, 1);
    }

    function testSignedButUnsubmittedUpdate() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));

        // Construct a valid portable Step 2 (A -> B) that was signed offline but NEVER submitted on source.
        _initChain(DEST_CHAIN_ID);
        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listB = _list(_ecdsa(addrB));
        uint256[] memory inB = new uint256[](1);
        inB[0] = KEY_B;
        PortableDigestLib.PortableChange[] memory cAB = new PortableDigestLib.PortableChange[](1);
        // Distinct chainScope (explicit allowlist) produces a digest never recorded as finalized on source.
        uint256[] memory onlyDest = new uint256[](1);
        onlyDest[0] = DEST_CHAIN_ID;
        bytes32 scope = PortableDigestLib.chainAllowlistScope(onlyDest);
        cAB[0] = _portableSignersChange(implementation, 1, listA, listB, inB, scope, false);
        (PortableDigestLib.PortableStep memory unsubmitted,) =
            _buildPortableStep(implementation, 1, listA, scope, onlyDest, cAB, KEY_A, bytes32(0), false);

        PortableDigestLib.PortableStep[] memory steps = new PortableDigestLib.PortableStep[](1);
        steps[0] = unsubmitted;

        // Signature-only mode accepts unsubmitted signed intent (recorded tradeoff).
        assertTrue(vm.revertToState(blank));
        _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        PortableRecoveryModule(proxy).importPortableUpdates(steps, false, address(0), false, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listB));

        // Execution-proven mode rejects unsubmitted intent (MissingExecutionProof).
        assertTrue(vm.revertToState(blank));
        (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        PortableRecoveryModule(proxy)
            .importPortableUpdates(steps, true, address(execOracle), false, _destLocalTransports());
        assertEq(abi.encode(account.signers()), abi.encode(listA));
    }

    function testRevertedMigrationOnSource() public {
        uint256 blank = vm.snapshotState();
        _initChain(SOURCE_CHAIN_ID);
        _direct(_aa(), _frames());

        // Attempt a migration V1 -> V2 with reverting initData (`activate` twice -> AlreadyInitialized).
        bytes memory badInit = _activate(_ecdsa(addrA));
        bytes memory badChange = _single(1, _code(nextImplementation, badInit));
        PackedUserOperation memory revertedOp = _op(proxy, "", _payCallData());
        revertedOp.nonce = PortableDigestLib.encodeOptInNonce(PortableDigestLib.ANY_CHAIN_SCOPE, 0);
        bytes32 opHash = ep.getUserOpHash(revertedOp);
        bytes32 valDigest = Transport4337(proxy).validationUpdateHash(opHash, badChange);
        bytes memory sig = _sig(KEY_A, valDigest);
        revertedOp.signature = abi.encodePacked(bytes4("BL01"), uint32(badChange.length), badChange, sig);

        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(AccountAuth.AlreadyInitialized.selector)
            )
        );
        _handle(revertedOp);
        // Source stayed on V1 at updateNonce 1, 0 payments.
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(paymentBox.payments(), 0);

        // Capture the reverted UserOp as an Approach 1 step (no finalized execution record exists!).
        PortableDigestLib.OriginalStep[] memory revSteps = new PortableDigestLib.OriginalStep[](1);
        revSteps[0] = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.USEROP_VALIDATION_UPDATE,
            claimedHash: valDigest,
            originalPayload: abi.encode(PortableDigestLib.UserOpPayload(EP, revertedOp)),
            context: PortableDigestLib.OriginalSigningContext({
                    sourceChainId: SOURCE_CHAIN_ID,
                    verifyingContract: proxy,
                    priorImplementation: implementation,
                    priorUpdateNonce: 1,
                    priorSigners: _list(_ecdsa(addrA)),
                    allowedChainIds: new uint256[](0)
                }),
            proofs: sig,
            postAuthorityHash: bytes32(0)
        });

        // Switch to destination existing V1 account.
        assertTrue(vm.revertToState(blank));
        _initChain(DEST_CHAIN_ID);
        _direct(_aa(), _recoveryTransport());
        MockExecutionProofVerifier emptyOracle = new MockExecutionProofVerifier();

        // Execution-proven import REJECTS the reverted migration!
        vm.expectRevert(PortableRecoveryModule.MissingExecutionProof.selector);
        PortableRecoveryModule(proxy)
            .importOriginalHistory(revSteps, true, address(emptyOracle), true, _destLocalTransports());
        assertEq(_target(), implementation);

        // Signature-only import CANNOT tell that source reverted (because opaque initData was discarded and target V2 is valid):
        // explicitly recorded limitation of signature-only import!
        PortableRecoveryModule(proxy).importOriginalHistory(revSteps, false, address(0), true, _destLocalTransports());
        assertEq(_target(), nextImplementation);
    }

    function testCommittedValidationUpdateFollowedByApplicationRevert() public {
        uint256 blank = vm.snapshotState();
        HistoryOptions memory opts = _defaultOpts(true);
        opts.step3RevertApp = true;
        CapturedHistory memory h = _captureSourceHistory(blank, opts);

        // Source proved: Step 3 update committed in validation BEFORE app reverted; 0 payments on source.
        assertTrue(h.step3UpdateCommittedBeforeApp);
        assertFalse(h.step3AppSucceeded);
        assertEq(h.sourcePayments, 0);

        // 1. Approach 1 execution-proven recovery SUCCEEDS (update committed despite app revert).
        MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importOriginalHistory,
                    (h.originalSteps, true, address(execOracle), true, _destLocalTransports())
                )
            );
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 0);

        // 2. Approach 2 execution-proven recovery SUCCEEDS.
        assertTrue(vm.revertToState(blank));
        execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
        BootloaderRecoveryProto(proxy)
            .recoverVia(
                address(recoveryModule),
                abi.encodeCall(
                    PortableRecoveryModule.importPortableUpdates,
                    (h.portableSteps, true, address(execOracle), false, _destLocalTransports())
                )
            );
        _assertRecoveredToV2WithB(proxy, h.sourcePayments, 0);

        // 3. Approach 3 home-chain proof recovery SUCCEEDS.
        assertTrue(vm.revertToState(blank));
        _initChain(DEST_CHAIN_ID);
        (address followerProxy,) = _deployZeroAuthorityFollower(h);
        ZeroAuthorityFollower(payable(followerProxy)).syncFromHome(h.homeProofStep3Full, _destLocalTransports());
        _assertRecoveredToV2WithB(followerProxy, h.sourcePayments, 0);
    }

    function testMeasureCalldataStorageWritesAndGas() public {
        uint256 blank = vm.snapshotState();
        CapturedHistory memory h = _captureSourceHistory(blank, _defaultOpts(true));

        // 1. Approach 1 (Opt-in) — Fresh chain
        {
            MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
            bytes memory inner = abi.encodeCall(
                PortableRecoveryModule.importOriginalHistory,
                (h.originalSteps, true, address(execOracle), true, _destLocalTransports())
            );
            bytes memory outer = abi.encodeCall(BootloaderRecoveryProto.recoverVia, (address(recoveryModule), inner));
            vm.record();
            uint256 g0 = gasleft();
            (bool ok,) = proxy.call(outer);
            uint256 used = g0 - gasleft();
            assertTrue(ok);
            (, bytes32[] memory writes) = vm.accesses(proxy);
            console2.log("METRIC Approach1_Fresh calldata_bytes", inner.length);
            console2.log("METRIC Approach1_Fresh proxy_sstore_ops", writes.length);
            console2.log("METRIC Approach1_Fresh proxy_unique_slots", _countUniqueSlots(writes));
            console2.log("METRIC Approach1_Fresh prototype_gas", used);
            _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
        }

        // 2. Approach 1 (Opt-in) — Partial existing V1
        {
            assertTrue(vm.revertToState(blank));
            (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
            bytes memory cd = abi.encodeCall(
                PortableRecoveryModule.importOriginalHistory,
                (_sliceOriginalFrom1(h.originalSteps), true, address(execOracle), true, _destLocalTransports())
            );
            vm.record();
            uint256 g0 = gasleft();
            (bool ok,) = proxy.call(cd);
            uint256 used = g0 - gasleft();
            assertTrue(ok);
            (, bytes32[] memory writes) = vm.accesses(proxy);
            console2.log("METRIC Approach1_PartialV1 calldata_bytes", cd.length);
            console2.log("METRIC Approach1_PartialV1 proxy_sstore_ops", writes.length);
            console2.log("METRIC Approach1_PartialV1 proxy_unique_slots", _countUniqueSlots(writes));
            console2.log("METRIC Approach1_PartialV1 prototype_gas", used);
            _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
        }

        // 3. Approach 2 (Portable Digest) — Fresh chain
        {
            assertTrue(vm.revertToState(blank));
            MockExecutionProofVerifier execOracle = _prepareFreshDest(h, DEST_CHAIN_ID);
            bytes memory inner = abi.encodeCall(
                PortableRecoveryModule.importPortableUpdates,
                (h.portableSteps, true, address(execOracle), false, _destLocalTransports())
            );
            bytes memory outer = abi.encodeCall(BootloaderRecoveryProto.recoverVia, (address(recoveryModule), inner));
            vm.record();
            uint256 g0 = gasleft();
            (bool ok,) = proxy.call(outer);
            uint256 used = g0 - gasleft();
            assertTrue(ok);
            (, bytes32[] memory writes) = vm.accesses(proxy);
            console2.log("METRIC Approach2_Fresh calldata_bytes", inner.length);
            console2.log("METRIC Approach2_Fresh proxy_sstore_ops", writes.length);
            console2.log("METRIC Approach2_Fresh proxy_unique_slots", _countUniqueSlots(writes));
            console2.log("METRIC Approach2_Fresh prototype_gas", used);
            _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
        }

        // 4. Approach 2 (Portable Digest) — Partial existing V1
        {
            assertTrue(vm.revertToState(blank));
            (MockExecutionProofVerifier execOracle,) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
            bytes memory cd = abi.encodeCall(
                PortableRecoveryModule.importPortableUpdates,
                (_slicePortableFrom1(h.portableSteps), true, address(execOracle), false, _destLocalTransports())
            );
            vm.record();
            uint256 g0 = gasleft();
            (bool ok,) = proxy.call(cd);
            uint256 used = g0 - gasleft();
            assertTrue(ok);
            (, bytes32[] memory writes) = vm.accesses(proxy);
            console2.log("METRIC Approach2_PartialV1 calldata_bytes", cd.length);
            console2.log("METRIC Approach2_PartialV1 proxy_sstore_ops", writes.length);
            console2.log("METRIC Approach2_PartialV1 proxy_unique_slots", _countUniqueSlots(writes));
            console2.log("METRIC Approach2_PartialV1 prototype_gas", used);
            _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
        }

        // 5. Approach 3 (Home-Chain State Proof, mocked verifier) — Fresh zero-authority follower
        {
            assertTrue(vm.revertToState(blank));
            _initChain(DEST_CHAIN_ID);
            (address followerProxy,) = _deployZeroAuthorityFollower(h);
            bytes memory cd =
                abi.encodeCall(ZeroAuthorityFollower.syncFromHome, (h.homeProofStep3Full, _destLocalTransports()));
            vm.record();
            uint256 g0 = gasleft();
            (bool ok,) = followerProxy.call(cd);
            uint256 used = g0 - gasleft();
            assertTrue(ok);
            (, bytes32[] memory writes) = vm.accesses(followerProxy);
            console2.log("METRIC Approach3_FreshFollower calldata_bytes", cd.length);
            console2.log("METRIC Approach3_FreshFollower proxy_sstore_ops", writes.length);
            console2.log("METRIC Approach3_FreshFollower proxy_unique_slots", _countUniqueSlots(writes));
            console2.log("METRIC Approach3_FreshFollower prototype_gas_excl_proof", used);
            _assertRecoveredToV2WithB(followerProxy, h.sourcePayments, 1);
        }

        // 6. Approach 3 (Home-Chain State Proof, mocked verifier) — Existing V1 with pre-installed sync module
        {
            assertTrue(vm.revertToState(blank));
            (, MockStateProofVerifier stateOracle) = _prepareExistingV1Dest(h, DEST_CHAIN_ID, true);
            vm.prank(proxy);
            PortableRecoveryModule(proxy).configureHomeChain(SOURCE_CHAIN_ID, h.sourceProxy, address(stateOracle));
            bytes memory cd =
                abi.encodeCall(PortableRecoveryModule.syncFromHome, (h.homeProofStep3Full, _destLocalTransports()));
            vm.record();
            uint256 g0 = gasleft();
            (bool ok,) = proxy.call(cd);
            uint256 used = g0 - gasleft();
            assertTrue(ok);
            (, bytes32[] memory writes) = vm.accesses(proxy);
            console2.log("METRIC Approach3_PartialV1 calldata_bytes", cd.length);
            console2.log("METRIC Approach3_PartialV1 proxy_sstore_ops", writes.length);
            console2.log("METRIC Approach3_PartialV1 proxy_unique_slots", _countUniqueSlots(writes));
            console2.log("METRIC Approach3_PartialV1 prototype_gas_excl_proof", used);
            _assertRecoveredToV2WithB(proxy, h.sourcePayments, 1);
        }
    }
}
