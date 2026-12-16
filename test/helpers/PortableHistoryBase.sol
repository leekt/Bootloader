// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {Vm, VmSafe} from "forge-std/Vm.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Signer} from "../../src/auth/Signer.sol";
import {AccountModular} from "../../src/examples/AccountModular.sol";
import {AccountUpdates} from "../../src/examples/AccountUpdates.sol";
import {FrameConstants as Frames} from "../../src/examples/ExampleConstants.sol";
import {FactoryAdapter} from "../../src/examples/transports/FactoryAdapters.sol";
import {Transport4337} from "../../src/examples/transports/Transport4337.sol";
import {TransportFrames} from "../../src/examples/transports/frames/TransportFrames.sol";
import {FrameSetup, StaticInstructions} from "./FrameSetup.sol";
import {
    HomeStateProof,
    MockExecutionProofVerifier,
    MockStateProofVerifier,
    SourceRecord,
    SourceState,
    Transition
} from "./PortableEvidence.sol";
import {
    BootloaderRecoveryProto,
    PaymentBox,
    PortableDigestLib,
    PortableRecoveryModule,
    ZeroAuthorityFollower
} from "./PortableUpdatePrototypes.sol";

/// @notice One source history, captured once, replayed into independent destination states.
/// @dev Separation rules the fixture enforces:
///  - Source and destination never share EVM state. Each runs from its own snapshot of a blank world.
///  - Every detached approval is built and signed before its source operation is submitted.
///  - Existing destination accounts are created before the source history runs, while A is still live.
///  - The capture holds A only in a memory key set and erases it as soon as the Frames rotation commits.
///    After that point the fixture has no code path that signs with A, except the isolated negative checks in
///    `_assertRetired` and the explicitly labeled leaked-key attacks, which model a compromised A.
///  - Evidence records are created by the fixture from source state it reads after checking each operation
///    committed. They carry original digests only.
abstract contract PortableHistoryBase is FrameSetup {
    uint256 internal constant SOURCE_CHAIN_ID = 1;
    uint256 internal constant DEST_CHAIN_ID = 8453;
    uint256 internal constant THIRD_CHAIN_ID = 10;

    uint256 internal constant KEY_A = OWNER_KEY;
    uint256 internal constant KEY_B = OTHER_KEY;
    uint256 internal constant KEY_C = 0xca11;

    uint256 internal constant PAYMENT_AMOUNT = 0.1 ether;
    // AccountSetup._base funds the predicted proxy address before anything is deployed there.
    uint256 internal constant ORIGINAL_FUNDS = 5 ether;
    uint256 internal constant SPEND = 1 ether;
    address internal constant RECIPIENT = address(0xF00D);
    address internal constant ATTACKER = address(0xBAD);
    uint256 internal constant HOME_BLOCK_STEP1 = 20_000_001;
    uint256 internal constant HOME_BLOCK_STEP2 = 20_000_002;
    uint256 internal constant HOME_BLOCK_STEP3 = 20_000_003;
    uint256 internal constant HOME_TIMESTAMP = 1_750_000_000;

    address internal addrA;
    address internal addrB;
    address internal addrC;

    PaymentBox internal paymentBox;
    MockExecutionProofVerifier internal execMock;
    MockStateProofVerifier internal stateMock;
    PortableRecoveryModule internal recovery;

    struct HistoryOptions {
        bool optIn;
        // Prospective extension: the opt-in tag also commits to the portable checkpoint. Implies optIn.
        bool orderedTag;
        uint256[] allowedChainIds;
        bool sourceOnlyTransportChange;
        bool step3RevertApp;
        bool atomicStep2And3;
    }

    /// @dev The only place the capture keeps private keys.
    struct Keys {
        uint256 a;
        uint256 b;
    }

    struct CapturedHistory {
        address sourceProxy;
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
        bytes step2FrameRaw;
        uint256 sourceFinalUpdateNonce;
        uint256 sourceFinalPortableSeq;
        bytes32 sourceAfterStep1Auth;
        bytes32 sourceAfterTransportAuth;
        bytes32 sourceAfterStep1PortableState;
        bytes32 sourceAfterTransportPortableState;
        bytes32 sourceFinalPortableState;
        // Signing actions. Original: what the source operations needed. Detached: extra portable approvals
        // (update signatures plus portable possession proofs for incoming keys).
        uint256 originalSignatures;
        uint256 localSignatures;
        uint256 detachedSignatures;
        PortableDigestLib.OriginalStep[] originalSteps;
        PortableDigestLib.PortableStep[] portableSteps;
        SourceRecord[] records;
        SourceState afterStep2;
        SourceState afterStep3;
        bytes32 evidenceHash;
    }

    struct FrameStep {
        PortableDigestLib.OriginalStep original;
        SourceRecord record;
        bytes32 sigHash;
        bytes32 txId;
        bytes raw;
    }

    struct Metric {
        uint256 calldataBytes;
        uint256 calldataGas;
        uint256 gas;
        uint256 lookupGas;
        uint256 sstores;
        uint256 slots;
    }

    /// @dev A state with nothing deployed. Every chain starts from it, so each chain's contracts sit at the
    /// same deterministic addresses as on any other chain.
    uint256 private cleanState;

    function setUp() public virtual override {
        addrA = vm.addr(KEY_A);
        addrB = vm.addr(KEY_B);
        addrC = vm.addr(KEY_C);
        cleanState = vm.snapshotState();
    }

    // =========================================================================
    // Chains, modules and destination states
    // =========================================================================

    function _initChain(uint256 chainId) internal {
        // The snapshot predates its own id in storage: restore the id after reverting.
        uint256 clean = cleanState;
        assertTrue(vm.revertToState(clean));
        cleanState = clean;
        vm.chainId(chainId);
        vm.warp(HOME_TIMESTAMP);
        _base();
        _setup4337();
        _setupFrames();
        _setup7710();
        paymentBox = PaymentBox(_deploy("PortableUpdatePrototypes.sol:PaymentBox", ""));
        execMock = new MockExecutionProofVerifier();
        stateMock = new MockStateProofVerifier();
    }

    function _newModule(PortableRecoveryModule.Policy policy, bool perChange, uint256 checkpoint)
        internal
        returns (PortableRecoveryModule)
    {
        return new PortableRecoveryModule(
            PortableRecoveryModule.Config({
                policy: policy,
                perChange: perChange,
                checkpoint: checkpoint,
                homeChain: SOURCE_CHAIN_ID,
                homeAccount: proxy,
                aa: module4337,
                secpVerifier: address(ecdsaVerifier),
                execution: execMock,
                state: stateMock
            })
        );
    }

    /// @notice An existing destination account created while A was still live: V1 with [A] at updateNonce 1,
    /// the same portable checkpoint as source step 1. With a module, A approved it as part of activation.
    function _prepareExistingV1(uint256 blank, PortableRecoveryModule.Policy policy, bool perChange, bool withModule)
        internal
        returns (uint256 snapshot)
    {
        assertTrue(vm.revertToState(blank));
        _initChain(DEST_CHAIN_ID);
        if (withModule) {
            recovery = _newModule(policy, perChange, 1);
            _direct(_aa(), recovery.descriptor());
        } else {
            _direct(_aa());
        }
        assertEq(_target(), implementation);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(addrA))));
        assertEq(account.updateNonce(), 1);
        assertEq(paymentBox.payments(), 0);
        assertEq(marker.hits(), 0);
        assertEq(proxy.balance, ORIGINAL_FUNDS);
        snapshot = vm.snapshotState();
    }

    function _enterExisting(uint256 snapshot, CapturedHistory memory h) internal {
        assertTrue(vm.revertToState(snapshot));
        _assertSameIdentity(h);
        _publishExecution(h);
    }

    /// @notice A fresh destination at the original address. The proxy address holds the pre-funded balance and
    /// no code until the unchanged factory deploys [A] on the canonical Bootloader. The recovery entry point is
    /// a SIMULATED Bootloader change (see BootloaderRecoveryProto).
    function _enterFresh(CapturedHistory memory h, PortableRecoveryModule.Policy policy, bool perChange)
        internal
        returns (uint256 createGas)
    {
        return _enterFreshOn(h, policy, perChange, DEST_CHAIN_ID);
    }

    function _enterFreshOn(
        CapturedHistory memory h,
        PortableRecoveryModule.Policy policy,
        bool perChange,
        uint256 chainId
    ) internal returns (uint256 createGas) {
        _initChain(chainId);
        _assertSameIdentity(h);
        assertEq(proxy.code.length, 0);
        assertEq(proxy.balance, ORIGINAL_FUNDS);
        uint256 before = gasleft();
        address created = issuer.create(_list(_ecdsa(addrA)));
        createGas = before - gasleft();
        assertEq(created, proxy);
        assertEq(_target(), address(core));
        assertEq(account.updateNonce(), 0);
        recovery = _newModule(policy, perChange, 0);
        _installRecoveryBootloader(address(recovery));
        _publishExecution(h);
    }

    /// @dev Runs BootloaderRecoveryProto's constructor at the canonical Bootloader address with the factory as
    /// deployer, so SELF and FACTORY are the original values. This is the only vm.etch over production code.
    function _installRecoveryBootloader(address module) internal {
        address at = address(core);
        bytes memory creation =
            bytes.concat(vm.getCode("PortableUpdatePrototypes.sol:BootloaderRecoveryProto"), abi.encode(module));
        vm.etch(at, creation);
        vm.prank(address(issuer));
        (bool ok, bytes memory runtime) = at.call("");
        assertTrue(ok);
        vm.etch(at, runtime);
    }

    function _recoverVia(bytes memory inner) internal pure returns (bytes memory) {
        return abi.encodeCall(BootloaderRecoveryProto.recoverVia, (inner));
    }

    function _assertSameIdentity(CapturedHistory memory h) internal view {
        assertEq(proxy, h.sourceProxy);
        assertEq(address(core), h.sourceCore);
        assertEq(implementation, h.sourceV1);
        assertEq(nextImplementation, h.sourceV2);
    }

    function _publishExecution(CapturedHistory memory h) internal {
        for (uint256 i; i < h.records.length; ++i) {
            execMock.observe(h.records[i]);
        }
    }

    function _publishHome(SourceState memory s, uint256 height, bool finalized) internal {
        stateMock.observe(SOURCE_CHAIN_ID, proxy, height, HOME_TIMESTAMP, finalized, s, s.implementation.codehash);
    }

    function _homeProof(SourceState memory s, uint256 height, bool includeImplementation)
        internal
        view
        returns (HomeStateProof memory p)
    {
        p.homeChainId = SOURCE_CHAIN_ID;
        p.homeAccount = proxy;
        p.blockNumber = height;
        p.timestamp = HOME_TIMESTAMP;
        p.signers = s.signers;
        p.homeUpdateNonce = s.nonce;
        if (includeImplementation) {
            p.includeImplementation = true;
            p.homeImplementation = s.implementation;
            p.homeImplementationCodeHash = s.implementation.codehash;
        }
    }

    /// @notice Separate-address authority-sync control. Funded separately: it cannot reach the original funds.
    function _deployFollower() internal returns (address follower, uint256 deployGas) {
        recovery = _newModule(PortableRecoveryModule.Policy.Home, false, 0);
        uint256 before = gasleft();
        ZeroAuthorityFollower logic = new ZeroAuthorityFollower(address(recovery));
        follower = address(new ERC1967Proxy(address(logic), ""));
        deployGas = before - gasleft();
        vm.deal(follower, ORIGINAL_FUNDS);
    }

    function _defaultOpts(bool optIn) internal pure returns (HistoryOptions memory opts) {
        opts.optIn = optIn;
    }

    function _divergentOpts(bool optIn) internal pure returns (HistoryOptions memory opts) {
        opts.optIn = optIn;
        opts.sourceOnlyTransportChange = true;
    }

    // =========================================================================
    // Source history
    // =========================================================================

    function _read() internal view returns (SourceState memory s) {
        s.implementation = _target();
        s.nonce = account.updateNonce();
        s.signers = account.signers();
    }

    function _scope(HistoryOptions memory opts) internal pure returns (bytes32) {
        return opts.allowedChainIds.length == 0
            ? PortableDigestLib.ANY_CHAIN_SCOPE
            : PortableDigestLib.chainAllowlistScope(opts.allowedChainIds);
    }

    /// @dev Today's opt-in tag is the chain scope. The prospective tag also commits to the portable checkpoint.
    function _tag(HistoryOptions memory opts, SourceState memory prior, uint256 seq) internal pure returns (bytes32) {
        bytes32 scope = _scope(opts);
        if (!opts.orderedTag) return scope;
        return PortableDigestLib.orderedScope(scope, Transition.state(prior.implementation, seq, prior.signers));
    }

    function _context(SourceState memory prior, HistoryOptions memory opts)
        internal
        view
        returns (PortableDigestLib.OriginalSigningContext memory)
    {
        return PortableDigestLib.OriginalSigningContext({
            sourceChainId: SOURCE_CHAIN_ID,
            verifyingContract: proxy,
            priorImplementation: prior.implementation,
            priorUpdateNonce: prior.nonce,
            priorSigners: prior.signers,
            allowedChainIds: opts.allowedChainIds
        });
    }

    function _detached(
        SourceState memory prior,
        uint256 seq,
        bytes32 chainScope,
        uint256[] memory allowedChainIds,
        PortableDigestLib.PortableChange[] memory changes,
        uint256 signingKey
    ) internal view returns (PortableDigestLib.PortableStep memory step) {
        PortableDigestLib.PortableUpdate memory u = PortableDigestLib.PortableUpdate({
            account: proxy,
            priorState: Transition.state(prior.implementation, seq, prior.signers),
            portableSeq: seq,
            chainScope: chainScope,
            sourceChainId: SOURCE_CHAIN_ID,
            changes: changes
        });
        step.update = u;
        step.signatures = _sig(signingKey, PortableDigestLib.portableUpdateDigest(u));
        step.allowedChainIds = allowedChainIds;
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
            ? Transition.config(priorImpl, priorSigners)
            : Transition.state(priorImpl, seq, priorSigners);
        bytes32 nextHash = keccak256(abi.encode(nextSigners));
        bytes[] memory proofs = new bytes[](nextSigners.length);
        for (uint256 i; i < nextSigners.length; ++i) {
            if (incomingKeys[i] != 0) {
                proofs[i] = _raw(
                    incomingKeys[i],
                    PortableDigestLib.portableAcceptKeyDigest(proxy, priorState, seq, chainScope, nextHash, i)
                );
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

    function _one(PortableDigestLib.PortableChange memory c)
        internal
        pure
        returns (PortableDigestLib.PortableChange[] memory list)
    {
        list = new PortableDigestLib.PortableChange[](1);
        list[0] = c;
    }

    function _keysFor(uint256 key) internal pure returns (uint256[] memory keys) {
        keys = new uint256[](1);
        keys[0] = key;
    }

    /// @notice Builds and signs a Frames transaction carrying `action` without submitting it.
    function _buildFrameUpdate(bytes memory action, uint256 signerKey, HistoryOptions memory opts, uint256 seq)
        internal
        view
        returns (PortableDigestLib.FramePayload memory frame, FrameStep memory s)
    {
        SourceState memory prior = _read();
        frame = _signedFrame(action, signerKey, _verifyCalldata(opts, prior, seq));
        s.sigHash = PortableDigestLib.frameSigHash(SOURCE_CHAIN_ID, proxy, frame);
        s.txId = PortableDigestLib.frameTxId(SOURCE_CHAIN_ID, proxy, frame);
        s.raw = PortableDigestLib.frameRaw(SOURCE_CHAIN_ID, proxy, frame);
        s.original = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.FRAMES_TX,
            claimedHash: s.sigHash,
            originalPayload: abi.encode(frame),
            context: _context(prior, opts),
            proofs: frame.proof,
            postAuthorityHash: bytes32(0)
        });
        s.record.prior = prior;
    }

    function _verifyCalldata(HistoryOptions memory opts, SourceState memory prior, uint256 seq)
        internal
        view
        returns (bytes memory cd)
    {
        cd = abi.encodeCall(TransportFrames.verifyFrame, (account.authorityHash()));
        if (opts.optIn || opts.orderedTag) cd = PortableDigestLib.encodeOptInSuffix(cd, _tag(opts, prior, seq));
    }

    /// @dev The proof signs EIP-8141 sig_hash, which elides the proof itself to [claim, 65].
    function _signedFrame(bytes memory action, uint256 signerKey, bytes memory verifyCalldata)
        internal
        view
        returns (PortableDigestLib.FramePayload memory frame)
    {
        frame = PortableDigestLib.FramePayload({
            nonce: vm.getNonce(proxy),
            deploy: "",
            adapterFrames: address(adapterFrames),
            verifyCalldata: verifyCalldata,
            action: action,
            key: bytes32(uint256(uint160(vm.addr(signerKey)))),
            proof: ""
        });
        (uint8 v, bytes32 r, bytes32 sig) =
            vm.sign(signerKey, PortableDigestLib.frameSigHash(SOURCE_CHAIN_ID, proxy, frame));
        frame.proof = abi.encodePacked(v - 27, r, sig);
    }

    /// @notice Submits a Frames transaction carrying `action`, signed by `signerKey`, and observes its effect.
    function _submitFrameUpdate(bytes memory action, uint256 signerKey, HistoryOptions memory opts, uint256 seq)
        internal
        returns (FrameStep memory s)
    {
        PortableDigestLib.FramePayload memory frame;
        (frame, s) = _buildFrameUpdate(action, signerKey, opts, seq);
        (bool ok,) = _processFrameCustomVerify(frame);
        assertTrue(ok);
        s.original.postAuthorityHash = account.authorityHash();
        s.record = SourceRecord(SOURCE_CHAIN_ID, proxy, vm.getBlockNumber(), s.sigHash, s.record.prior, _read());
    }

    /// @notice Executes the history on SOURCE_CHAIN_ID, captures all evidence, then reverts to `blank`.
    /// Step 1: ERC-4337 first use installs V1 with [A]. Optional source-only transport install.
    /// Step 2: Frames rotation A -> B (or A -> B with V1 -> V2 atomically). Step 3: a UserOp from B migrates
    /// V1 -> V2 during validation and pays PAYMENT_AMOUNT once (or its application reverts).
    function _captureSourceHistory(uint256 blank, HistoryOptions memory opts)
        internal
        returns (CapturedHistory memory h)
    {
        assertTrue(vm.revertToState(blank));
        _initChain(SOURCE_CHAIN_ID);
        Keys memory k = Keys(KEY_A, KEY_B);
        if (opts.orderedTag) opts.optIn = true;

        h.sourceProxy = proxy;
        h.sourceCore = address(core);
        h.sourceV1 = implementation;
        h.sourceV2 = nextImplementation;

        Signer[] memory listA = _list(_ecdsa(addrA));
        Signer[] memory listB = _list(_ecdsa(addrB));
        uint256 count = opts.atomicStep2And3 ? 2 : 3;
        h.originalSteps = new PortableDigestLib.OriginalStep[](count);
        h.portableSteps = new PortableDigestLib.PortableStep[](count);
        h.records = new SourceRecord[](count);
        bytes32 scope = _scope(opts);

        // Step 1. The prior state is the counterfactual genesis that the CREATE2 address commits to.
        vm.roll(HOME_BLOCK_STEP1);
        SourceState memory prior = SourceState(address(core), 0, listA);
        h.portableSteps[0] =
            _detached(prior, 0, scope, opts.allowedChainIds, _one(_portableImplChange(implementation)), k.a);
        h.detachedSignatures += 1;
        {
            bytes memory setup1 = abi.encodeCall(
                AccountModular.activate, (keccak256(abi.encode(listA)), _twoTransports(_aa(), _frames()))
            );
            if (opts.optIn) setup1 = PortableDigestLib.encodeOptInSuffix(setup1, _tag(opts, prior, 0));
            bytes[] memory bootCalls = _migration(implementation, setup1);
            bytes32 installDigest = PortableDigestLib.bootloaderExecuteHash(
                SOURCE_CHAIN_ID,
                proxy,
                PortableDigestLib.authorityHash(address(core), 0, listA),
                address(adapter4337),
                bootCalls
            );
            h.step1InstallApproval = _sig(k.a, installDigest);
            PackedUserOperation memory op1 = _op(
                proxy,
                abi.encodePacked(
                    address(adapter4337),
                    abi.encodeCall(FactoryAdapter.createAccount, (listA, bootCalls, h.step1InstallApproval))
                ),
                _mark()
            );
            h.step1UserOpSignature =
                _sig(k.a, _executionHash(op1, PortableDigestLib.authorityHash(implementation, 1, listA)));
            op1.signature = h.step1UserOpSignature;
            h.originalSignatures += 2;
            assertNotEq(keccak256(h.step1InstallApproval), keccak256(h.step1UserOpSignature));
            h.portableSteps[0].originalDigest = installDigest;

            _receipt(op1, true);
            SourceState memory result = _read();
            assertEq(result.implementation, implementation);
            assertEq(abi.encode(result.signers), abi.encode(listA));
            assertEq(result.nonce, 1);
            h.originalSteps[0] = PortableDigestLib.OriginalStep({
                kind: PortableDigestLib.OriginalStepKind.BOOTLOADER_FIRST_USE,
                claimedHash: installDigest,
                originalPayload: abi.encode(PortableDigestLib.BootloaderPayload(address(adapter4337), bootCalls)),
                context: _context(prior, opts),
                proofs: h.step1InstallApproval,
                postAuthorityHash: account.authorityHash()
            });
            h.records[0] = SourceRecord(SOURCE_CHAIN_ID, proxy, vm.getBlockNumber(), installDigest, prior, result);
        }
        h.sourceAfterStep1Auth = account.authorityHash();
        h.sourceAfterStep1PortableState = Transition.state(implementation, 1, listA);

        // Optional source-only local transport change. It is a local change, not a portable one.
        if (opts.sourceOnlyTransportChange) {
            _manage(_install(_delegation()));
            h.localSignatures += 1;
            assertEq(account.updateNonce(), 2);
            assertEq(account.executorFor(address(manager)), module7710);
        }
        h.sourceAfterTransportAuth = account.authorityHash();
        h.sourceAfterTransportPortableState = Transition.state(implementation, 1, listA);

        // Step 2. The detached approval and B's portable possession proof are signed first.
        vm.roll(HOME_BLOCK_STEP2);
        prior = _read();
        {
            PortableDigestLib.PortableChange[] memory c2 =
                new PortableDigestLib.PortableChange[](opts.atomicStep2And3 ? 2 : 1);
            c2[0] = _portableSignersChange(implementation, 1, listA, listB, _keysFor(k.b), scope, false);
            if (opts.atomicStep2And3) c2[1] = _portableImplChange(nextImplementation);
            h.portableSteps[1] = _detached(prior, 1, scope, opts.allowedChainIds, c2, k.a);
            h.detachedSignatures += 2;
        }
        {
            bytes memory rotateCall = _provenAt(addrB, k.b, account.authorityHash());
            bytes memory action = opts.atomicStep2And3
                ? _pair(prior.nonce, rotateCall, _code(nextImplementation, ""))
                : _single(prior.nonce, rotateCall);
            FrameStep memory s = _submitFrameUpdate(action, k.a, opts, 1);
            h.originalSignatures += 2;
            // A has signed everything it will ever sign for this account. Erase it.
            delete k.a;
            h.portableSteps[1].originalDigest = s.sigHash;
            h.step2FrameSigHash = s.sigHash;
            h.step2FrameTxId = s.txId;
            h.step2FrameRaw = s.raw;
            h.originalSteps[1] = s.original;
            h.records[1] = s.record;
            h.afterStep2 = s.record.result;
        }
        assertEq(abi.encode(account.signers()), abi.encode(listB));
        assertEq(account.updateNonce(), prior.nonce + (opts.atomicStep2And3 ? 2 : 1));
        assertEq(_target(), opts.atomicStep2And3 ? nextImplementation : implementation);

        if (!opts.atomicStep2And3) _captureStep3(h, opts, k, scope, listB);

        h.sourcePayments = paymentBox.payments();
        h.sourcePaymentTotal = paymentBox.totalReceived();
        h.sourceMarkerHits = marker.hits();
        h.sourceFinalUpdateNonce = account.updateNonce();
        h.sourceFinalPortableSeq = count;
        h.sourceFinalPortableState = Transition.state(_target(), count, account.signers());
        h.evidenceHash = _evidenceHash(h);
        assertTrue(vm.revertToState(blank));
    }

    function _captureStep3(
        CapturedHistory memory h,
        HistoryOptions memory opts,
        Keys memory k,
        bytes32 scope,
        Signer[] memory listB
    ) private {
        vm.roll(HOME_BLOCK_STEP3);
        SourceState memory prior = _read();
        // B approves the detached migration before the UserOp exists.
        h.portableSteps[2] =
            _detached(prior, 2, scope, opts.allowedChainIds, _one(_portableImplChange(nextImplementation)), k.b);
        h.detachedSignatures += 1;

        bytes memory change = _single(prior.nonce, _code(nextImplementation, ""));
        PackedUserOperation memory op =
            _op(proxy, "", opts.step3RevertApp ? _app(abi.encodeCall(marker.fail, ())) : _payCallData());
        uint192 key;
        if (opts.optIn) {
            op.nonce = PortableDigestLib.encodeOptInNonce(_tag(opts, prior, 2), 0);
            key = uint192(op.nonce >> 64);
        }
        bytes32 opHash = ep.getUserOpHash(op);
        assertEq(opHash, PortableDigestLib.userOpHash(SOURCE_CHAIN_ID, EP, op));
        bytes32 digest = Transport4337(proxy).validationUpdateHash(opHash, change);
        assertEq(
            digest,
            PortableDigestLib.validationUpdateHash(SOURCE_CHAIN_ID, proxy, account.authorityHash(), opHash, change)
        );
        bytes memory framed = _sig(k.b, digest);
        h.originalSignatures += 1;
        op.signature = abi.encodePacked(bytes4("BL01"), uint32(change.length), change, framed);
        h.portableSteps[2].originalDigest = digest;

        // Commit check: the operation settled, the update was logged before the application outcome, the
        // EntryPoint nonce was consumed and the implementation moved. Only then is a record created.
        vm.recordLogs();
        _handle(op);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 updated = type(uint256).max;
        uint256 outcome = type(uint256).max;
        bool settled;
        bool success;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == proxy && logs[i].topics[0] == AccountUpdates.ImplementationUpdated.selector) {
                updated = i;
            } else if (
                (logs[i].emitter == address(paymentBox) && logs[i].topics[0] == PaymentBox.PaymentReceived.selector)
                    || (logs[i].emitter == EP && logs[i].topics[0] == IEntryPoint.UserOperationRevertReason.selector)
            ) {
                outcome = i;
            } else if (logs[i].emitter == EP && logs[i].topics[0] == IEntryPoint.UserOperationEvent.selector) {
                assertEq(logs[i].topics[1], opHash);
                (, success,,) = abi.decode(logs[i].data, (uint256, bool, uint256, uint256));
                settled = true;
            }
        }
        assertTrue(settled && updated < outcome && outcome != type(uint256).max);
        assertEq(success, !opts.step3RevertApp);
        assertEq(ep.getNonce(proxy, key), op.nonce + 1);
        h.step3UpdateCommittedBeforeApp = updated < outcome;
        h.step3AppSucceeded = success;

        SourceState memory result = _read();
        assertEq(result.implementation, nextImplementation);
        assertEq(abi.encode(result.signers), abi.encode(listB));
        assertEq(result.nonce, prior.nonce + 1);
        assertEq(paymentBox.payments(), opts.step3RevertApp ? 0 : 1);
        h.originalSteps[2] = PortableDigestLib.OriginalStep({
            kind: PortableDigestLib.OriginalStepKind.USEROP_VALIDATION_UPDATE,
            claimedHash: digest,
            originalPayload: abi.encode(PortableDigestLib.UserOpPayload(EP, op)),
            context: _context(prior, opts),
            proofs: framed,
            postAuthorityHash: account.authorityHash()
        });
        h.records[2] = SourceRecord(SOURCE_CHAIN_ID, proxy, vm.getBlockNumber(), digest, prior, result);
        h.afterStep3 = result;
    }

    function _payCallData() internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(paymentBox), PAYMENT_AMOUNT, abi.encodeCall(PaymentBox.pay, ()));
        return abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls)));
    }

    function _spendCallData() internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = Execution(RECIPIENT, SPEND, "");
        return abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls)));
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

        // Run the real TransportFrames.verifyFrame statically with the signed VERIFY calldata (and any tag).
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

    // =========================================================================
    // Acceptance checks
    // =========================================================================

    /// @notice Required for every supported recovery: implementation, ordered signers, payments, retired
    /// authority and a fresh destination UserOp from B that spends the account's own balance.
    function _assertRecovered(
        address target,
        CapturedHistory memory h,
        uint256 expectedSourcePayments,
        bool originalAddress
    ) internal {
        AccountModular acc = AccountModular(payable(target));
        assertEq(address(uint160(uint256(vm.load(target, ERC1967Utils.IMPLEMENTATION_SLOT)))), nextImplementation);
        assertEq(abi.encode(acc.signers()), abi.encode(_list(_ecdsa(addrB))));

        assertEq(h.sourcePayments, expectedSourcePayments);
        assertEq(paymentBox.payments(), 0);
        assertEq(paymentBox.totalReceived(), 0);
        assertEq(marker.hits(), 0);
        if (originalAddress) assertEq(target, h.sourceProxy);
        else assertNotEq(target, h.sourceProxy);

        _assertRetired(target);

        uint256 before = RECIPIENT.balance;
        PackedUserOperation memory op = _op(target, "", _spendCallData());
        op.signature = _sig(KEY_B, _executionHash(op, acc.authorityHash()));
        _receipt(op, true);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), target);
        assertEq(RECIPIENT.balance, before + SPEND);
        assertEq(paymentBox.payments(), 0);
        assertEq(_evidenceHash(h), h.evidenceHash);
    }

    /// @dev Negative checks with test signer A, isolated in a snapshot that is discarded afterwards.
    function _assertRetired(address target) internal {
        uint256 snapshot = vm.snapshotState();
        AccountModular acc = AccountModular(payable(target));
        bytes memory bogus = _single(acc.updateNonce(), _code(implementation, ""));
        bytes memory sigA = _sig(KEY_A, acc.signedUpdateHash(bogus, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        acc.executeWithSignature(bogus, DEADLINE, sigA);
        PackedUserOperation memory opA = _op(target, "", _mark());
        opA.signature = _sig(KEY_A, _executionHash(opA, acc.authorityHash()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(opA);
        assertTrue(vm.revertToStateAndDelete(snapshot));
    }

    function _evidenceHash(CapturedHistory memory h) internal pure returns (bytes32) {
        return keccak256(abi.encode(h.originalSteps, h.portableSteps, h.records));
    }

    // =========================================================================
    // Copies and measurement
    // =========================================================================

    /// @dev Deep copies: memory struct assignment aliases, so a slice must never share elements with `h`.
    function _originalFrom(PortableDigestLib.OriginalStep[] memory all, uint256 start)
        internal
        pure
        returns (PortableDigestLib.OriginalStep[] memory tail)
    {
        PortableDigestLib.OriginalStep[] memory copy = abi.decode(abi.encode(all), (PortableDigestLib.OriginalStep[]));
        tail = new PortableDigestLib.OriginalStep[](all.length - start);
        for (uint256 i = start; i < all.length; ++i) {
            tail[i - start] = copy[i];
        }
    }

    function _portableFrom(PortableDigestLib.PortableStep[] memory all, uint256 start)
        internal
        pure
        returns (PortableDigestLib.PortableStep[] memory tail)
    {
        PortableDigestLib.PortableStep[] memory copy = abi.decode(abi.encode(all), (PortableDigestLib.PortableStep[]));
        tail = new PortableDigestLib.PortableStep[](all.length - start);
        for (uint256 i = start; i < all.length; ++i) {
            tail[i - start] = copy[i];
        }
    }

    function _originalAt(PortableDigestLib.OriginalStep[] memory all, uint256 index)
        internal
        pure
        returns (PortableDigestLib.OriginalStep[] memory one)
    {
        one = new PortableDigestLib.OriginalStep[](1);
        one[0] = abi.decode(abi.encode(all[index]), (PortableDigestLib.OriginalStep));
    }

    function _portableAt(PortableDigestLib.PortableStep[] memory all, uint256 index)
        internal
        pure
        returns (PortableDigestLib.PortableStep[] memory one)
    {
        one = new PortableDigestLib.PortableStep[](1);
        one[0] = abi.decode(abi.encode(all[index]), (PortableDigestLib.PortableStep));
    }

    /// @notice Calls `target` with exactly `cd` and reports what that call cost.
    /// calldataGas prices `cd` at 16 per nonzero and 4 per zero byte (EIP-2028), excluding any floor.
    function _measure(string memory label, address target, bytes memory cd) internal returns (Metric memory m) {
        vm.record();
        uint256 before = gasleft();
        (bool ok, bytes memory ret) = target.call(cd);
        m.gas = before - gasleft();
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        m.lookupGas = abi.decode(ret, (uint256));
        (, bytes32[] memory writes) = vm.accesses(target);
        m.calldataBytes = cd.length;
        for (uint256 i; i < cd.length; ++i) {
            m.calldataGas += cd[i] == 0 ? 4 : 16;
        }
        m.sstores = writes.length;
        m.slots = _countUniqueSlots(writes);
        console2.log(string.concat("METRIC ", label));
        console2.log("  calldata_bytes", m.calldataBytes);
        console2.log("  calldata_gas_eip2028", m.calldataGas);
        console2.log("  execution_gas", m.gas);
        console2.log("  mock_lookup_gas", m.lookupGas);
        console2.log("  execution_gas_excl_mock", m.gas - m.lookupGas);
        console2.log("  proxy_sstores", m.sstores);
        console2.log("  proxy_unique_slots", m.slots);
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
