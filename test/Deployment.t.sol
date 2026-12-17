// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract DeploymentTest is AccountSetup {
    function _empty() private view {
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testDeterministicDeploymentVectors() public view {
        // Independently computed with ethers for src/examples/vectors.json.
        assertEq(address(issuer), 0xa6E9c41Adab5F66d7EFfE5104596468C2f910429);
        assertEq(implementation, 0xB41d7dFf0E3D512e59282bc379b4f68c5d5aa1aE);
        assertEq(address(adapter4337), 0x9B83B7cb67b22af692f66A14402d013d2c9045C0);
        assertEq(address(adapterFrames), 0x1fbf75a3153bD6A333BEd3aef7eb1DD43D03057b);
        assertEq(module4337, 0x1A3b3bDf3bb9B459b888eb69F597761D18D87431);
        assertEq(module7710, 0x5766Ca2C9993E739c8D6d54e586125E83B76A76e);
        assertEq(moduleFrames, 0xE4766E21Cfb373954e76f067ad78A065358A5741);
        assertEq(address(claims), 0x2Ba43bB562105958f395690F3E592ceeeBeC8a6D);
        assertEq(address(core), 0xE08E5AE04dBce62E444340309f97F66D106A8EC9);
        assertEq(address(ecdsaVerifier), 0x2d2ABc8a36110D6fF80C1574143A31350F831e73);
        assertEq(address(sphincsVerifier), 0xc926c2a8ca99dC037e3664e25018b3E6fe7c5A13);
        assertEq(proxy, 0xf094f5a9D1AB7163bDf65B1735ffB0aF1596d38D);
        Signer memory pq =
            Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(issuer.getAddress(_list(pq), 0), 0xC77C53B830FB45Da1ef029d7B3d9872a42D3537C);
        Signer[] memory hybrid = new Signer[](2);
        hybrid[0] = _ecdsa(owner);
        hybrid[1] = pq;
        assertEq(issuer.getAddress(hybrid, 0), 0x828cF3021C4309FB510Ab3C539aCb23415126D6a);
        (hybrid[0], hybrid[1]) = (hybrid[1], hybrid[0]);
        assertEq(issuer.getAddress(hybrid, 0), 0xC1288A14f0Ad94676dB96e5eC6714ce07abd797f);
    }

    function testSaltNonceDeploysDistinctAccountsAtUpdateNonceZero() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        bytes32 salt = keccak256(abi.encode(initial, uint256(7)));
        address otherNonce = vm.computeCreate2Address(salt, _proxyHash(), address(issuer));
        assertEq(otherNonce, 0x90153a85343b3cA3d948BaFC6Bd5c645A2a0F4dd); // ethers nonce 7
        assertEq(issuer.getAddress(initial, 7), otherNonce);
        assertNotEq(otherNonce, proxy);
        assertEq(issuer.create(initial, 7), otherNonce);
        assertEq(issuer.create(initial, 0), proxy);
        Bootloader deployed = Bootloader(otherNonce);
        assertEq(abi.encode(deployed.signers()), abi.encode(initial));
        assertEq(deployed.updateNonce(), 0);
        vm.prank(address(issuer));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        deployed.initializeBootloader(_list(_ecdsa(other)));
        assertEq(abi.encode(deployed.signers()), abi.encode(initial));
    }

    function testSaltNonceWorksForSignedFirstUse() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        address predicted = issuer.getAddress(initial, 5);
        bytes memory setup = _setup(_one(_aa()));
        bytes[] memory calls = _migration(implementation, setup);
        bytes memory approval = _sig(OWNER_KEY, _bootHash(predicted, address(this), initial, 0, calls));
        assertEq(issuer.createAndMigrateWithSig(initial, 5, calls, approval), predicted);
        assertEq(AccountModular(payable(predicted)).implementation(), implementation);
        assertEq(AccountModular(payable(predicted)).updateNonce(), 1);
    }

    function _proxyHash() private view returns (bytes32) {
        return
            keccak256(bytes.concat(vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"), abi.encode(address(core), bytes(""))));
    }

    function testCreate2CommitsSignersAndNonceWithFixedProxyCode() public {
        Signer memory initial = _ecdsa(owner);
        bytes32 salt = keccak256(abi.encode(_list(initial), uint256(0)));
        assertEq(proxy, vm.computeCreate2Address(salt, _proxyHash(), address(issuer)));
        assertNotEq(proxy, issuer.getAddress(_list(_ecdsa(other)), 0));
        assertNotEq(proxy, issuer.getAddress(_list(Signer(sphincsVerifier, abi.encodePacked(owner))), 0));
        vm.etch(address(ecdsaVerifier), "");
        vm.expectRevert(abi.encodeWithSelector(SignerLib.NotAVerifier.selector, ecdsaVerifier));
        issuer.getAddress(_list(initial), 0);
    }

    function testOnlyIssuerCreatesAndOnlySenderStorageChangesOnBothRoutes() public {
        uint256 before = vm.snapshotState();
        _traceInstallation(adapter4337, address(ep.senderCreator()), _setup(_one(_aa())));
        assertTrue(vm.revertToState(before));
        _traceInstallation(adapterFrames, FRAME_CALLER, _setup(_one(_frames())));
    }

    function _traceInstallation(FactoryAdapter adapter, address caller, bytes memory setup) private {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory signature = _approval(address(adapter), target, setup);
        bytes[] memory calls = _migration(target, setup);
        bytes[3] memory expected = [
            abi.encodeCall(Bootloader.initializeBootloader, _list(initial)),
            abi.encodeCall(Bootloader.execute, (OPDATA, _bootData(address(adapter), calls, signature))),
            calls[0]
        ];
        vm.startStateDiffRecording();
        vm.prank(caller);
        address deployed = adapter.createAndMigrateWithSig(_list(initial), 0, calls, signature);
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        assertEq(deployed, proxy);
        uint256 creations;
        uint256 bootCalls;
        for (uint256 i; i < trace.length; ++i) {
            VmSafe.AccountAccess memory entry = trace[i];
            if (entry.kind == VmSafe.AccountAccessKind.DelegateCall && entry.account == address(core)) {
                assertEq(entry.data, expected[bootCalls]);
                ++bootCalls;
            }
            if (entry.kind == VmSafe.AccountAccessKind.Create) {
                assertEq(entry.accessor, address(issuer));
                assertEq(entry.account, proxy);
                ++creations;
            }
            for (uint256 j; j < entry.storageAccesses.length; ++j) {
                assertEq(entry.storageAccesses[j].account, proxy);
            }
        }
        assertEq(creations, 1);
        assertEq(bootCalls, expected.length);
    }

    function testAdaptersAreRestrictedAndCannotSubstituteForEachOther() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory signature = _approval(address(adapter4337), target, setup);
        address creator = address(ep.senderCreator());
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAndMigrateWithClaim(_list(initial), 0, _migration(target, setup));
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), signature);
        _empty();
    }

    function testProxyAuthenticatesSignerDestinationInitBytesChainAndRelay() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory approval = _approval(address(this), target, setup);
        bytes memory wrongKey = _sig(OTHER_KEY, _installationHash(address(this), initial, target, setup));
        bytes memory changedInit = bytes.concat(setup, hex"00");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), "");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(nextImplementation, setup), approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, changedInit), approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, initData), approval);
        _empty();
    }

    function testMissingWrongOrRevertingSetupRollsBackCreation() public {
        _rejectSetup(implementation, "", Bootloader.InvalidSetup.selector);
        _rejectSetup(implementation, _activate(_ecdsa(other)), AccountUpdates.InvalidSetup.selector);
        _rejectSetup(address(core), _activate(_ecdsa(owner)), AccountAuth.InvalidImplementation.selector);
        _rejectSetup(implementation, _keys(_ecdsa(owner)), AccountUpdates.Unauthorized.selector);
        _rejectSetup(implementation, _mark(), AccountUpdates.Unauthorized.selector);
        _direct(_aa());
    }

    function testImplementationItselfCannotBeInitializedOrUsedForExecution() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory initData = _activate(initial);
        bytes memory approval = _approval(address(this), implementation, initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.initializeBootloader(_list(initial));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.setSigners(_list(initial), _proofs(""));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.migrate(implementation, initData);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        core.execute(OPDATA, _bootData(address(this), _migration(implementation, initData), approval));
        _empty();
    }

    function testInstalledCodeIsIndependentOfTheBootloader() public {
        _direct(_aa());
        vm.etch(address(core), "");
        _receipt(_update(_single(1, _code(nextImplementation, "")), "", OWNER_KEY), true);
        _manage(_install(_frames()));
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(_target(), nextImplementation);
        assertEq(account.updateNonce(), 3);
    }

    function testNeitherReplayNorNewSetupResetsAnExistingAccount() public {
        Signer memory initial = _ecdsa(owner);
        address target = implementation;
        bytes memory setup = _activate(initial);
        bytes memory approval = _approval(address(this), target, setup);
        assertEq(issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_updates(_code(nextImplementation, "")), OWNER_KEY);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), approval);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapter4337.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), aa);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAndMigrateWithSig(_list(initial), 0, _migration(target, setup), frames);
        vm.prank(proxy);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        account.activate(keccak256(abi.encode(_list(initial))), _one(_aa()));
        assertEq(_target(), nextImplementation);
        assertEq(account.initialAuthority(), original);
        assertEq(account.updateNonce(), 2);
    }

    function testEntryPointRollsBackBadSetupAndBadSecondApproval() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory invalid = _activate(_ecdsa(other));
        bytes memory signature = _approval(address(adapter4337), implementation, invalid);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(
                FactoryAdapter.createAndMigrateWithSig,
                (_list(initial), 0, _migration(implementation, invalid), signature)
            )
        );
        PackedUserOperation memory bad = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _list(initial)));
        bad.signature = _sig(OWNER_KEY, _executionHash(bad, state));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA13 initCode failed or OOG"));
        _handle(bad);
        _empty();
        bad = _firstOp();
        bad.signature = _sig(OTHER_KEY, _executionHash(bad, state));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(bad);
        _empty();
    }

    function testInitCodeCannotBeUsedToResetWithFreshUserOpNonce() public {
        PackedUserOperation memory first = _firstOp();
        _receipt(first, true);
        _signed(_updates(_code(nextImplementation, "")), OWNER_KEY);
        // v0.9 skips initCode for a deployed sender. Its current authority still has to sign.
        first.nonce = 1;
        bytes32 oldState = account.initialAuthority();
        first.signature = _sig(OWNER_KEY, _executionHash(first, oldState));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(first);
        assertEq(_target(), nextImplementation);
        assertEq(account.updateNonce(), 2);
        assertEq(ep.getNonce(proxy, 0), 1);
        assertEq(marker.hits(), 1);
    }
}
