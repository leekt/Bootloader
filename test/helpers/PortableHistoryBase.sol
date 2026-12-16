// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {Signer} from "../../src/auth/Signer.sol";
import {AccountModular} from "../../src/examples/AccountModular.sol";
import {AccountUpdates} from "../../src/examples/AccountUpdates.sol";
import {FrameConstants as Frames} from "../../src/examples/ExampleConstants.sol";
import {FactoryAdapter} from "../../src/examples/transports/FactoryAdapters.sol";
import {Transport4337} from "../../src/examples/transports/Transport4337.sol";
import {TransportFrames} from "../../src/examples/transports/frames/TransportFrames.sol";
import {FrameSetup, StaticInstructions} from "./FrameSetup.sol";
import {
    BootloaderRecoveryProto,
    MockExecutionProofVerifier,
    MockStateProofVerifier,
    PaymentBox,
    PortableDigestLib,
    PortableRecoveryModule,
    ZeroAuthorityFollower
} from "./PortableUpdatePrototypes.sol";

/// @notice Shared source-history builder and independent-chain harness for cross-chain portability experiments.
abstract contract PortableHistoryBase is FrameSetup {
    uint256 internal constant SOURCE_CHAIN_ID = 1;
    uint256 internal constant DEST_CHAIN_ID = 8453;
    uint256 internal constant THIRD_CHAIN_ID = 10;

    uint256 internal constant KEY_A = OWNER_KEY;
    uint256 internal constant KEY_B = OTHER_KEY;
    uint256 internal constant KEY_C = 0xca11;

    uint256 internal constant PAYMENT_AMOUNT = 0.1 ether;
    uint256 internal constant HOME_BLOCK_STEP1 = 20_000_001;
    uint256 internal constant HOME_BLOCK_STEP2 = 20_000_002;
    uint256 internal constant HOME_BLOCK_STEP3 = 20_000_003;
    uint256 internal constant HOME_TIMESTAMP = 1_750_000_000;

    address internal addrA;
    address internal addrB;
    address internal addrC;

    PaymentBox internal paymentBox;
    PortableRecoveryModule internal recoveryModule;

    struct HistoryOptions {
        bool optIn;
        bytes32 chainScope;
        uint256[] allowedChainIds;
        bool sourceOnlyTransportChange;
        bool step3RevertApp;
        bool atomicStep2And3;
    }

    struct FinalizedExecRecord {
        uint256 sourceChainId;
        address account;
        bytes32 digest;
        bytes32 postAuthorityHash;
    }

    struct CapturedHistory {
        address sourceProxy;
        address sourceIssuer;
        address sourceCore;
        address sourceV1;
        address sourceV2;
        uint256 sourcePayments;
        uint256 sourcePaymentTotal;
        uint256 sourceMarkerHits;
        bool step3UpdateCommittedBeforeApp;
        bool step3AppSucceeded;
        bytes step1InstallApproval;
        bytes step1UserOpSignature;
        bytes32 step2FrameSigHash;
        bytes32 step2FrameTxId;
        uint256 sourceFinalUpdateNonce;
        uint256 sourceFinalPortableSeq;
        bytes32 sourceAfterStep1Auth;
        bytes32 sourceAfterTransportAuth;
        bytes32 sourceAfterStep2Auth;
        bytes32 sourceAfterStep3Auth;
        bytes32 sourceAfterStep1PortableState;
        bytes32 sourceAfterTransportPortableState;
        bytes32 sourceAfterStep2PortableState;
        bytes32 sourceAfterStep3PortableState;
        PortableDigestLib.OriginalStep[] originalSteps;
        PortableDigestLib.PortableStep[] portableSteps;
        FinalizedExecRecord[] originalExecRecords;
        FinalizedExecRecord[] portableExecRecords;
        PortableDigestLib.HomeStateProof homeProofStep2Only;
        PortableDigestLib.HomeStateProof homeProofStep3SignersOnly;
        PortableDigestLib.HomeStateProof homeProofStep3Full;
    }

    function setUp() public virtual override {
        addrA = vm.addr(KEY_A);
        addrB = vm.addr(KEY_B);
        addrC = vm.addr(KEY_C);
    }

    function _initChain(uint256 chainId) internal {
        vm.chainId(chainId);
        vm.warp(HOME_TIMESTAMP);
        _base();
        _setup4337();
        _setupFrames();
        _setup7710();
        paymentBox = PaymentBox(_deploy("PortableUpdatePrototypes.sol:PaymentBox", ""));
        recoveryModule = PortableRecoveryModule(_deploy("PortableUpdatePrototypes.sol:PortableRecoveryModule", ""));
    }

    function _recoveryTransport() internal view returns (AccountModular.Transport memory) {
        bytes4[] memory selectors = new bytes4[](7);
        selectors[0] = PortableRecoveryModule.importOriginalHistory.selector;
        selectors[1] = PortableRecoveryModule.importPortableUpdates.selector;
        selectors[2] = PortableRecoveryModule.syncFromHome.selector;
        selectors[3] = PortableRecoveryModule.configureHomeChain.selector;
        selectors[4] = PortableRecoveryModule.setInitialPortableSeq.selector;
        selectors[5] = PortableRecoveryModule.portableSeq.selector;
        selectors[6] = PortableRecoveryModule.lastSyncedBlock.selector;
        return AccountModular.Transport(address(recoveryModule), selectors, address(0));
    }

    function _destLocalTransports() internal view returns (AccountModular.Transport[] memory list) {
        list = new AccountModular.Transport[](1);
        list[0] = _aa();
    }

    function _twoTransports(AccountModular.Transport memory a, AccountModular.Transport memory b)
        internal
        pure
        returns (AccountModular.Transport[] memory list)
    {
        list = new AccountModular.Transport[](2);
        list[0] = a;
        list[1] = b;
    }

    function _payCallData() internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(paymentBox), PAYMENT_AMOUNT, abi.encodeCall(PaymentBox.pay, ()));
        return abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls)));
    }

    function _defaultOpts(bool optIn) internal pure returns (HistoryOptions memory opts) {
        opts.optIn = optIn;
        opts.chainScope = optIn ? PortableDigestLib.ANY_CHAIN_SCOPE : bytes32(0);
    }

    function _processFrameCustomVerify(PortableDigestLib.FramePayload memory f)
        internal
        returns (bool ok, bytes memory ret)
    {
        require(f.nonce == vm.getNonce(proxy), WrongNonce());
        require(f.proof.length == 65);
        bytes32 sigHash = PortableDigestLib.frameSigHash(block.chainid, proxy, f);
        model.begin(proxy, sigHash);
        model.proofFrame(SECP, f.key, 0, f.proof);
        uint256 index = 1;
        if (f.deploy.length != 0) {
            vm.prank(FRAME_CALLER, FRAME_CALLER);
            (bool created, bytes memory result) = f.adapterFrames.call(f.deploy);
            require(created && abi.decode(result, (address)) == proxy);
            ++index;
        }
        require(proxy.code.length != 0);
        model.verifyFrame(3);

        // Execute real TransportFrames.verifyFrame statically with custom verifyCalldata (e.g. opt-in suffix).
        address helper = claims.frameHelper();
        vm.etch(helper, address(new StaticInstructions(model, index, address(claims))).code);
        vm.startStateDiffRecording();
        vm.prank(FRAME_CALLER, FRAME_CALLER);
        (bool verified, bytes memory reason) = proxy.staticcall(f.verifyCalldata);
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        require(verified, VerificationFailed(reason));
        bytes32 approve = keccak256(abi.encodePacked(Frames.APPROVE, uint256(3)));
        bool approved;
        for (uint256 i; i < trace.length; ++i) {
            VmSafe.AccountAccess memory a = trace[i];
            if (
                a.kind == VmSafe.AccountAccessKind.DelegateCall && a.account == helper && !a.reverted
                    && keccak256(a.data) == approve
            ) {
                approved = true;
                break;
            }
        }
        require(approved, MissingApproval());

        vm.prank(proxy);
        model.approve(3);
        require(model.senderApproved() && model.payer() == proxy);
        vm.setNonce(proxy, vm.getNonce(proxy) + 1);
        vm.prank(proxy, proxy);
        return proxy.call(f.action);
    }

    function _buildPortableStep(
        address priorImpl,
        uint256 seq,
        Signer[] memory priorSigners,
        bytes32 chainScope,
        uint256[] memory allowedChainIds,
        PortableDigestLib.PortableChange[] memory changes,
        uint256 signingKey,
        bytes32 postAuth,
        bool priorStateOnly
    ) internal view returns (PortableDigestLib.PortableStep memory step, bytes32 digest) {
        bytes32 priorState = priorStateOnly
            ? PortableDigestLib.portableStateNoSeq(priorImpl, priorSigners)
            : PortableDigestLib.portableState(priorImpl, seq, priorSigners);
        PortableDigestLib.PortableUpdate memory u = PortableDigestLib.PortableUpdate({
            account: proxy,
            priorState: priorState,
            portableSeq: seq,
            chainScope: chainScope,
            sourceChainId: SOURCE_CHAIN_ID,
            changes: changes
        });
        digest = PortableDigestLib.portableUpdateDigest(u);
        step = PortableDigestLib.PortableStep({
            update: u,
            signatures: _sig(signingKey, digest),
            allowedChainIds: allowedChainIds,
            postAuthorityHash: postAuth
        });
    }

    function _portableSignersChange(
        address priorImpl,
        uint256 seq,
        Signer[] memory priorSigners,
        Signer[] memory nextSigners,
        uint256[] memory incomingKeys,
        bytes32 chainScope,
        bool priorStateOnly
    ) internal view returns (PortableDigestLib.PortableChange memory) {
        bytes32 priorState = priorStateOnly
            ? PortableDigestLib.portableStateNoSeq(priorImpl, priorSigners)
            : PortableDigestLib.portableState(priorImpl, seq, priorSigners);
        bytes32 nextHash = keccak256(abi.encode(nextSigners));
        bytes[] memory proofs = new bytes[](nextSigners.length);
        for (uint256 i; i < nextSigners.length; ++i) {
            if (incomingKeys[i] != 0) {
                bytes32 pd = PortableDigestLib.portableAcceptKeyDigest(proxy, priorState, seq, chainScope, nextHash, i);
                proofs[i] = _raw(incomingKeys[i], pd);
            }
        }
        return PortableDigestLib.PortableChange({
            kind: PortableDigestLib.PortableChangeKind.SET_SIGNERS, data: abi.encode(nextSigners, proofs)
        });
    }

    function _portableImplChange(address targetImpl) internal pure returns (PortableDigestLib.PortableChange memory) {
        return PortableDigestLib.PortableChange({
            kind: PortableDigestLib.PortableChangeKind.SET_IMPLEMENTATION, data: abi.encode(targetImpl)
        });
    }

    /// @notice Executes the full history on SOURCE_CHAIN_ID, captures all evidence, then reverts to `blank`.
    function _captureSourceHistory(uint256 blank, HistoryOptions memory opts)
        internal
        returns (CapturedHistory memory h)
    {
        assertTrue(vm.revertToState(blank));
        _initChain(SOURCE_CHAIN_ID);

        h.sourceProxy = proxy;
        h.sourceIssuer = address(issuer);
        h.sourceCore = address(core);
        h.sourceV1 = implementation;
        h.sourceV2 = nextImplementation;

        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listB = _list(_ecdsa(addrB));

        uint256 stepCount = opts.atomicStep2And3 ? 2 : 3;
        h.originalSteps = new PortableDigestLib.OriginalStep[](stepCount);
        h.portableSteps = new PortableDigestLib.PortableStep[](stepCount);
        h.originalExecRecords = new FinalizedExecRecord[](stepCount);
        h.portableExecRecords = new FinalizedExecRecord[](stepCount);

        bytes32 portableScope = opts.chainScope == bytes32(0) ? PortableDigestLib.ANY_CHAIN_SCOPE : opts.chainScope;

        // =====================================================================
        // Step 1: Install V1 with A via ERC-4337 first-use flow
        // =====================================================================
        vm.roll(HOME_BLOCK_STEP1);
        bytes memory setup1 =
            abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(listA)), _twoTransports(_aa(), _frames())));
        if (opts.optIn) {
            setup1 = PortableDigestLib.encodeOptInSuffix(setup1, opts.chainScope);
        }
        bytes[] memory bootCalls = _migration(implementation, setup1);
        bytes32 bootState0 = PortableDigestLib.authorityHash(address(core), 0, listA);
        bytes32 installDigest = PortableDigestLib.bootloaderExecuteHash(
            SOURCE_CHAIN_ID, proxy, bootState0, address(adapter4337), bootCalls
        );
        bytes memory installApproval = _sig(KEY_A, installDigest);
        bytes memory initCode1 = abi.encodePacked(
            address(adapter4337), abi.encodeCall(FactoryAdapter.createAccount, (listA, bootCalls, installApproval))
        );
        PackedUserOperation memory op1 = _op(proxy, initCode1, _mark());
        bytes32 stateAfterStep1 = PortableDigestLib.authorityHash(implementation, 1, listA);
        bytes memory userOpSig1 = _sig(KEY_A, _executionHash(op1, stateAfterStep1));
        op1.signature = userOpSig1;

        // Capture installation approval separately from UserOp signature.
        h.step1InstallApproval = installApproval;
        h.step1UserOpSignature = userOpSig1;
        assertNotEq(keccak256(installApproval), keccak256(userOpSig1));

        _receipt(op1, true);
        assertEq(_target(), implementation);
        assertEq(abi.encode(account.signers()), abi.encode(listA));
        assertEq(account.updateNonce(), 1);
        assertEq(marker.hits(), 1);
        assertEq(paymentBox.payments(), 0);

        h.sourceAfterStep1Auth = account.authorityHash();
        h.sourceAfterStep1PortableState = PortableDigestLib.portableState(implementation, 1, listA);

        h.originalSteps[0] = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.BOOTLOADER_FIRST_USE,
            claimedHash: installDigest,
            originalPayload: abi.encode(PortableDigestLib.BootloaderPayload(address(adapter4337), bootCalls)),
            context: PortableDigestLib.OriginalSigningContext({
                sourceChainId: SOURCE_CHAIN_ID,
                verifyingContract: proxy,
                priorImplementation: address(core),
                priorUpdateNonce: 0,
                priorSigners: listA,
                allowedChainIds: opts.allowedChainIds
            }),
            proofs: installApproval,
            postAuthorityHash: h.sourceAfterStep1Auth
        });
        h.originalExecRecords[0] = FinalizedExecRecord(SOURCE_CHAIN_ID, proxy, installDigest, h.sourceAfterStep1Auth);

        {
            PortableDigestLib.PortableChange[] memory c1 = new PortableDigestLib.PortableChange[](1);
            c1[0] = _portableImplChange(implementation);
            bytes32 pd1;
            (h.portableSteps[0], pd1) = _buildPortableStep(
                address(core), 0, listA, portableScope, opts.allowedChainIds, c1, KEY_A, h.sourceAfterStep1Auth, false
            );
            h.portableExecRecords[0] = FinalizedExecRecord(SOURCE_CHAIN_ID, proxy, pd1, h.sourceAfterStep1Auth);
        }

        // =====================================================================
        // Optional Step 1.5: Source-only local transport change (between install and rotation)
        // =====================================================================
        if (opts.sourceOnlyTransportChange) {
            _manage(_install(_delegation()));
            assertEq(account.updateNonce(), 2);
            assertEq(account.executorFor(address(manager)), module7710);
        }
        h.sourceAfterTransportAuth = account.authorityHash();
        h.sourceAfterTransportPortableState = PortableDigestLib.portableState(implementation, 1, listA);

        // =====================================================================
        // Step 2: Rotate A -> B via Frames (or atomic rotate + migrate when opts.atomicStep2And3)
        // =====================================================================
        vm.roll(HOME_BLOCK_STEP2);
        uint256 nonceBeforeStep2 = account.updateNonce();
        bytes32 authBeforeStep2 = account.authorityHash();
        bytes memory rotateCall = _provenAt(addrB, KEY_B, authBeforeStep2);
        bytes memory action2 = opts.atomicStep2And3
            ? _pair(nonceBeforeStep2, rotateCall, _code(nextImplementation, ""))
            : _single(nonceBeforeStep2, rotateCall);

        bytes memory verifyCalldata2 = abi.encodeCall(TransportFrames.verifyFrame, (authBeforeStep2));
        if (opts.optIn) {
            verifyCalldata2 = PortableDigestLib.encodeOptInSuffix(verifyCalldata2, opts.chainScope);
        }

        PortableDigestLib.FramePayload memory frame2 = PortableDigestLib.FramePayload({
            nonce: vm.getNonce(proxy),
            deploy: "",
            adapterFrames: address(adapterFrames),
            verifyCalldata: verifyCalldata2,
            action: action2,
            key: bytes32(uint256(uint160(addrA))),
            proof: ""
        });
        bytes32 sigHash2 = PortableDigestLib.frameSigHash(SOURCE_CHAIN_ID, proxy, frame2);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(KEY_A, sigHash2);
        frame2.proof = abi.encodePacked(v2 - 27, r2, s2);
        bytes32 txId2 = PortableDigestLib.frameTxId(SOURCE_CHAIN_ID, proxy, frame2);
        h.step2FrameSigHash = sigHash2;
        h.step2FrameTxId = txId2;
        assertNotEq(sigHash2, txId2);

        (bool frameOk,) = _processFrameCustomVerify(frame2);
        assertTrue(frameOk);
        assertEq(abi.encode(account.signers()), abi.encode(listB));
        h.sourceAfterStep2Auth = account.authorityHash();

        if (opts.atomicStep2And3) {
            assertEq(_target(), nextImplementation);
            assertEq(account.updateNonce(), nonceBeforeStep2 + 2);
            h.sourceAfterStep2PortableState = PortableDigestLib.portableState(nextImplementation, 2, listB);
        } else {
            assertEq(_target(), implementation);
            assertEq(account.updateNonce(), nonceBeforeStep2 + 1);
            h.sourceAfterStep2PortableState = PortableDigestLib.portableState(implementation, 2, listB);
        }

        h.originalSteps[1] = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.FRAMES_TX,
            claimedHash: sigHash2,
            originalPayload: abi.encode(frame2),
            context: PortableDigestLib.OriginalSigningContext({
                sourceChainId: SOURCE_CHAIN_ID,
                verifyingContract: proxy,
                priorImplementation: implementation,
                priorUpdateNonce: nonceBeforeStep2,
                priorSigners: listA,
                allowedChainIds: opts.allowedChainIds
            }),
            proofs: frame2.proof,
            postAuthorityHash: h.sourceAfterStep2Auth
        });
        h.originalExecRecords[1] = FinalizedExecRecord(SOURCE_CHAIN_ID, proxy, sigHash2, h.sourceAfterStep2Auth);

        {
            uint256[] memory incoming = new uint256[](1);
            incoming[0] = KEY_B;
            PortableDigestLib.PortableChange[] memory c2 =
                new PortableDigestLib.PortableChange[](opts.atomicStep2And3 ? 2 : 1);
            c2[0] = _portableSignersChange(implementation, 1, listA, listB, incoming, portableScope, false);
            if (opts.atomicStep2And3) {
                c2[1] = _portableImplChange(nextImplementation);
            }
            bytes32 pd2;
            (h.portableSteps[1], pd2) = _buildPortableStep(
                implementation, 1, listA, portableScope, opts.allowedChainIds, c2, KEY_A, h.sourceAfterStep2Auth, false
            );
            h.portableExecRecords[1] = FinalizedExecRecord(SOURCE_CHAIN_ID, proxy, pd2, h.sourceAfterStep2Auth);
        }

        h.homeProofStep2Only = PortableDigestLib.HomeStateProof({
            homeChainId: SOURCE_CHAIN_ID,
            homeAccount: proxy,
            blockNumber: HOME_BLOCK_STEP2,
            timestamp: HOME_TIMESTAMP,
            signers: listB,
            homeUpdateNonce: account.updateNonce(),
            includeImplementation: false,
            homeImplementation: address(0),
            homeImplementationCodeHash: bytes32(0)
        });

        // Key A is now retired! Step 3 uses ONLY key B.
        if (opts.atomicStep2And3) {
            h.sourceFinalUpdateNonce = account.updateNonce();
            h.sourceFinalPortableSeq = 2;
            h.sourceAfterStep3Auth = h.sourceAfterStep2Auth;
            h.sourceAfterStep3PortableState = h.sourceAfterStep2PortableState;
            h.sourcePayments = paymentBox.payments();
            h.sourcePaymentTotal = paymentBox.totalReceived();
            h.sourceMarkerHits = marker.hits();
            assertTrue(vm.revertToState(blank));
            return h;
        }

        // =====================================================================
        // Step 3: UserOp migrates V1 -> V2 during validation and makes 1 test payment (or reverts app)
        // =====================================================================
        vm.roll(HOME_BLOCK_STEP3);
        uint256 nonceBeforeStep3 = account.updateNonce();
        bytes32 authBeforeStep3 = account.authorityHash();
        bytes memory change3 = _single(nonceBeforeStep3, _code(nextImplementation, ""));
        bytes memory appCall3 = opts.step3RevertApp ? _app(abi.encodeCall(marker.fail, ())) : _payCallData();

        PackedUserOperation memory op3 = _op(proxy, "", appCall3);
        if (opts.optIn) {
            op3.nonce = PortableDigestLib.encodeOptInNonce(opts.chainScope, 0);
        }
        bytes32 opHash3 = ep.getUserOpHash(op3);
        assertEq(opHash3, PortableDigestLib.userOpHash(SOURCE_CHAIN_ID, EP, op3));
        bytes32 valDigest3 = Transport4337(proxy).validationUpdateHash(opHash3, change3);
        assertEq(
            valDigest3,
            PortableDigestLib.validationUpdateHash(SOURCE_CHAIN_ID, proxy, authBeforeStep3, opHash3, change3)
        );
        bytes memory framedSig3 = _sig(KEY_B, valDigest3);
        op3.signature = abi.encodePacked(bytes4("BL01"), uint32(change3.length), change3, framedSig3);

        // Execute and record exact event ordering to prove validation-time commit before application execution.
        vm.recordLogs();
        _handle(op3);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        uint256 implUpdatedIdx = type(uint256).max;
        uint256 paymentIdx = type(uint256).max;
        uint256 revertReasonIdx = type(uint256).max;
        bool userOpSuccess;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == proxy && logs[i].topics[0] == AccountUpdates.ImplementationUpdated.selector) {
                implUpdatedIdx = i;
            } else if (
                logs[i].emitter == address(paymentBox) && logs[i].topics[0] == PaymentBox.PaymentReceived.selector
            ) {
                paymentIdx = i;
            } else if (logs[i].emitter == EP && logs[i].topics[0] == IEntryPoint.UserOperationRevertReason.selector) {
                revertReasonIdx = i;
            } else if (logs[i].emitter == EP && logs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                (, userOpSuccess,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
            }
        }
        assertTrue(implUpdatedIdx != type(uint256).max);
        if (opts.step3RevertApp) {
            assertFalse(userOpSuccess);
            assertTrue(revertReasonIdx != type(uint256).max && implUpdatedIdx < revertReasonIdx);
            h.step3UpdateCommittedBeforeApp = implUpdatedIdx < revertReasonIdx;
        } else {
            assertTrue(userOpSuccess);
            assertTrue(paymentIdx != type(uint256).max && implUpdatedIdx < paymentIdx);
            h.step3UpdateCommittedBeforeApp = implUpdatedIdx < paymentIdx;
        }
        h.step3AppSucceeded = userOpSuccess;

        assertEq(_target(), nextImplementation);
        assertEq(abi.encode(account.signers()), abi.encode(listB));
        assertEq(account.updateNonce(), nonceBeforeStep3 + 1);
        assertEq(paymentBox.payments(), opts.step3RevertApp ? 0 : 1);

        h.sourcePayments = paymentBox.payments();
        h.sourcePaymentTotal = paymentBox.totalReceived();
        h.sourceMarkerHits = marker.hits();
        h.sourceFinalUpdateNonce = account.updateNonce();
        h.sourceFinalPortableSeq = 3;
        h.sourceAfterStep3Auth = account.authorityHash();
        h.sourceAfterStep3PortableState = PortableDigestLib.portableState(nextImplementation, 3, listB);

        h.originalSteps[2] = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.USEROP_VALIDATION_UPDATE,
            claimedHash: valDigest3,
            originalPayload: abi.encode(PortableDigestLib.UserOpPayload(EP, op3)),
            context: PortableDigestLib.OriginalSigningContext({
                sourceChainId: SOURCE_CHAIN_ID,
                verifyingContract: proxy,
                priorImplementation: implementation,
                priorUpdateNonce: nonceBeforeStep3,
                priorSigners: listB,
                allowedChainIds: opts.allowedChainIds
            }),
            proofs: framedSig3,
            postAuthorityHash: h.sourceAfterStep3Auth
        });
        h.originalExecRecords[2] = FinalizedExecRecord(SOURCE_CHAIN_ID, proxy, valDigest3, h.sourceAfterStep3Auth);

        {
            PortableDigestLib.PortableChange[] memory c3 = new PortableDigestLib.PortableChange[](1);
            c3[0] = _portableImplChange(nextImplementation);
            bytes32 pd3;
            (h.portableSteps[2], pd3) = _buildPortableStep(
                implementation, 2, listB, portableScope, opts.allowedChainIds, c3, KEY_B, h.sourceAfterStep3Auth, false
            );
            h.portableExecRecords[2] = FinalizedExecRecord(SOURCE_CHAIN_ID, proxy, pd3, h.sourceAfterStep3Auth);
        }

        h.homeProofStep3SignersOnly = PortableDigestLib.HomeStateProof({
            homeChainId: SOURCE_CHAIN_ID,
            homeAccount: proxy,
            blockNumber: HOME_BLOCK_STEP3,
            timestamp: HOME_TIMESTAMP,
            signers: listB,
            homeUpdateNonce: h.sourceFinalUpdateNonce,
            includeImplementation: false,
            homeImplementation: address(0),
            homeImplementationCodeHash: bytes32(0)
        });
        h.homeProofStep3Full = PortableDigestLib.HomeStateProof({
            homeChainId: SOURCE_CHAIN_ID,
            homeAccount: proxy,
            blockNumber: HOME_BLOCK_STEP3 + 1,
            timestamp: HOME_TIMESTAMP,
            signers: listB,
            homeUpdateNonce: h.sourceFinalUpdateNonce,
            includeImplementation: true,
            homeImplementation: nextImplementation,
            homeImplementationCodeHash: nextImplementation.codehash
        });

        // Revert back to blank so destination chain starts with completely independent storage.
        assertTrue(vm.revertToState(blank));
    }

    /// @notice Prepares a fresh destination chain with counterfactual identity preserved and BootloaderRecoveryProto etched at core.
    function _prepareFreshDest(CapturedHistory memory h, uint256 destChainId)
        internal
        returns (MockExecutionProofVerifier execOracle)
    {
        _initChain(destChainId);
        assertEq(proxy, h.sourceProxy);
        assertEq(address(issuer), h.sourceIssuer);
        assertEq(address(core), h.sourceCore);
        assertEq(implementation, h.sourceV1);
        assertEq(nextImplementation, h.sourceV2);
        assertEq(proxy.code.length, 0);

        // Permissionless creation via unchanged BootloaderFactory keeps identical counterfactual address.
        assertEq(issuer.create(_list(_ecdsa(addrA))), proxy);
        assertEq(_target(), address(core));
        assertEq(Bootloader(proxy).updateNonce(), 0);

        // Prototype-only: etch BootloaderRecoveryProto at core to test adding a recovery entrypoint without changing src/.
        BootloaderRecoveryProto proto = new BootloaderRecoveryProto(address(issuer), address(core));
        vm.etch(address(core), address(proto).code);

        execOracle = _deployExecOracle(h);
    }

    /// @notice Prepares an existing destination V1 account with key A at matching checkpoint (updateNonce = 1, portableSeq = 1).
    function _prepareExistingV1Dest(CapturedHistory memory h, uint256 destChainId, bool withRecoveryModule)
        internal
        returns (MockExecutionProofVerifier execOracle, MockStateProofVerifier stateOracle)
    {
        _initChain(destChainId);
        assertEq(proxy, h.sourceProxy);
        assertEq(implementation, h.sourceV1);
        assertEq(nextImplementation, h.sourceV2);

        if (withRecoveryModule) {
            _direct(_aa(), _recoveryTransport());
            // Checkpoint after Step 1: V1 installed with A -> portableSeq = 1.
            vm.prank(proxy);
            PortableRecoveryModule(proxy).setInitialPortableSeq(1);
        } else {
            _direct(_aa());
        }
        assertEq(_target(), implementation);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(addrA))));
        assertEq(account.updateNonce(), 1);
        assertEq(paymentBox.payments(), 0);
        assertEq(marker.hits(), 0);

        execOracle = _deployExecOracle(h);
        stateOracle = _deployStateOracle(h);
    }

    function _deployExecOracle(CapturedHistory memory h) internal returns (MockExecutionProofVerifier execOracle) {
        execOracle = new MockExecutionProofVerifier();
        for (uint256 i; i < h.originalExecRecords.length; ++i) {
            FinalizedExecRecord memory r = h.originalExecRecords[i];
            execOracle.recordFinalized(r.sourceChainId, r.account, r.digest, r.postAuthorityHash);
        }
        for (uint256 i; i < h.portableExecRecords.length; ++i) {
            FinalizedExecRecord memory r = h.portableExecRecords[i];
            execOracle.recordFinalized(r.sourceChainId, r.account, r.digest, r.postAuthorityHash);
        }
    }

    function _deployStateOracle(CapturedHistory memory h) internal returns (MockStateProofVerifier stateOracle) {
        stateOracle = new MockStateProofVerifier();
        stateOracle.recordHomeSnapshot(
            h.homeProofStep2Only.homeChainId,
            h.homeProofStep2Only.homeAccount,
            h.homeProofStep2Only.blockNumber,
            h.homeProofStep2Only.timestamp,
            true,
            h.homeProofStep2Only.signers,
            h.homeProofStep2Only.homeUpdateNonce,
            implementation,
            implementation.codehash
        );
        stateOracle.recordHomeSnapshot(
            h.homeProofStep3SignersOnly.homeChainId,
            h.homeProofStep3SignersOnly.homeAccount,
            h.homeProofStep3SignersOnly.blockNumber,
            h.homeProofStep3SignersOnly.timestamp,
            true,
            h.homeProofStep3SignersOnly.signers,
            h.homeProofStep3SignersOnly.homeUpdateNonce,
            nextImplementation,
            nextImplementation.codehash
        );
        stateOracle.recordHomeSnapshot(
            h.homeProofStep3Full.homeChainId,
            h.homeProofStep3Full.homeAccount,
            h.homeProofStep3Full.blockNumber,
            h.homeProofStep3Full.timestamp,
            true,
            h.homeProofStep3Full.signers,
            h.homeProofStep3Full.homeUpdateNonce,
            h.homeProofStep3Full.homeImplementation,
            h.homeProofStep3Full.homeImplementationCodeHash
        );
    }

    function _deployZeroAuthorityFollower(CapturedHistory memory h)
        internal
        returns (address followerProxy, MockStateProofVerifier stateOracle)
    {
        stateOracle = _deployStateOracle(h);
        ZeroAuthorityFollower followerImpl = new ZeroAuthorityFollower(address(recoveryModule));
        bytes memory init = abi.encodeCall(
            ZeroAuthorityFollower.initializeFollower, (SOURCE_CHAIN_ID, h.sourceProxy, address(stateOracle))
        );
        followerProxy = address(new ERC1967Proxy(address(followerImpl), init));
        vm.deal(followerProxy, 5 ether);
    }

    /// @notice Full post-recovery assertion suite required for every supported recovery path.
    function _assertRecoveredToV2WithB(address targetProxy, uint256 sourcePayments, uint256 expectedSourcePayments)
        internal
    {
        AccountModular targetAcc = AccountModular(payable(targetProxy));
        address targetImpl = address(uint160(uint256(vm.load(targetProxy, ERC1967Utils.IMPLEMENTATION_SLOT))));

        // 1. V2 is installed and ordered signer list is [B].
        assertEq(targetImpl, nextImplementation);
        Signer[] memory current = targetAcc.signers();
        assertEq(current.length, 1);
        assertEq(address(current[0].verifier), address(ecdsaVerifier));
        assertEq(current[0].key, abi.encodePacked(addrB));

        // 2. Source had exact expected payments; destination has zero payments and zero replayed app calls.
        assertEq(sourcePayments, expectedSourcePayments);
        assertEq(paymentBox.payments(), 0);
        assertEq(paymentBox.totalReceived(), 0);
        assertEq(marker.hits(), 0);

        // 3. Key A has NO remaining authority on destination (both relayed signed update and ERC-4337 UserOp fail).
        bytes memory bogusUpdate = _single(targetAcc.updateNonce(), _code(implementation, ""));
        bytes memory sigAUpdate = _sig(KEY_A, targetAcc.signedUpdateHash(bogusUpdate, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        targetAcc.executeWithSignature(bogusUpdate, DEADLINE, sigAUpdate);

        PackedUserOperation memory opA = _op(targetProxy, "", _mark());
        opA.signature = _sig(KEY_A, _executionHash(opA, targetAcc.authorityHash()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(opA);

        // 4. New destination ERC-4337 UserOp from B succeeds without triggering any destination payment.
        PackedUserOperation memory opB = _op(targetProxy, "", _mark());
        opB.signature = _sig(KEY_B, _executionHash(opB, targetAcc.authorityHash()));
        _receipt(opB, true);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), targetProxy);
        assertEq(paymentBox.payments(), 0);
    }

    function _sliceOriginalFrom1(PortableDigestLib.OriginalStep[] memory all)
        internal
        pure
        returns (PortableDigestLib.OriginalStep[] memory tail)
    {
        tail = new PortableDigestLib.OriginalStep[](all.length - 1);
        for (uint256 i = 1; i < all.length; ++i) {
            tail[i - 1] = all[i];
        }
    }

    function _slicePortableFrom1(PortableDigestLib.PortableStep[] memory all)
        internal
        pure
        returns (PortableDigestLib.PortableStep[] memory tail)
    {
        tail = new PortableDigestLib.PortableStep[](all.length - 1);
        for (uint256 i = 1; i < all.length; ++i) {
            tail[i - 1] = all[i];
        }
    }

    function _copyHomeProof(PortableDigestLib.HomeStateProof memory src)
        internal
        pure
        returns (PortableDigestLib.HomeStateProof memory dst)
    {
        dst = abi.decode(abi.encode(src), (PortableDigestLib.HomeStateProof));
    }

    function _countUniqueSlots(bytes32[] memory slots) internal pure returns (uint256 unique) {
        for (uint256 i; i < slots.length; ++i) {
            bool seen;
            for (uint256 j; j < i; ++j) {
                if (slots[j] == slots[i]) {
                    seen = true;
                    break;
                }
            }
            if (!seen) ++unique;
        }
    }
}
