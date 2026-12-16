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
        assertEq(address(issuer), 0xd4A670ECFcD88Bc2347B658B6DCeF505DAe5919f);
        assertEq(implementation, 0x8f92670Aa61C9FC4158b4464290C2033C3FEE83A);
        assertEq(address(adapter4337), 0x58b0DF0A7Ae24B442112761172F03990C39B3B01);
        assertEq(address(adapterFrames), 0x4F8119e2E891b6f7129B4E77c0D8baF295D41d75);
        assertEq(module4337, 0x27aBbf3447f0B74c111dA943C0995Cc252cA1a3A);
        assertEq(module7710, 0x5766Ca2C9993E739c8D6d54e586125E83B76A76e);
        assertEq(moduleFrames, 0x8E41a0e3A4038B5b03C57300b6c1BecfF2C57d67);
        assertEq(address(claims), 0x9c49331b1c3F7A71080dBcbBf054e1010C734A7f);
        assertEq(address(core), 0x1dc40e4e30a6659A6744cB6e5d307D61D98379eb);
        assertEq(address(ecdsaVerifier), 0x2d2ABc8a36110D6fF80C1574143A31350F831e73);
        assertEq(address(sphincsVerifier), 0xc926c2a8ca99dC037e3664e25018b3E6fe7c5A13);
        assertEq(proxy, 0xF45FB73A58FcCE83912Bf095107592EE10DA9f0e);
        Signer memory pq =
            Signer(sphincsVerifier, hex"111111111111111111111111111111111111111111111111111111111111111111111111");
        assertEq(issuer.getAddress(_list(pq), 0), 0xB6F59891062A767c4B2724407b2142421c735009);
        Signer[] memory hybrid = new Signer[](2);
        hybrid[0] = _ecdsa(owner);
        hybrid[1] = pq;
        assertEq(issuer.getAddress(hybrid, 0), 0xDE6d11AC147787c49d244A52690339690D4ca2fb);
        (hybrid[0], hybrid[1]) = (hybrid[1], hybrid[0]);
        assertEq(issuer.getAddress(hybrid, 0), 0x0bda084670F670fBEC7D0F6Af5331766d74c468F);
    }

    function testSaltNonceDeploysDistinctAccountsAtUpdateNonceZero() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(Bootloader.initializeBootloader, initial))
        );
        address otherNonce = vm.computeCreate2Address(bytes32(uint256(7)), keccak256(init), address(issuer));
        assertEq(issuer.getAddress(initial, 7), otherNonce);
        assertNotEq(otherNonce, proxy);
        assertEq(issuer.create(initial, 7), otherNonce);
        assertEq(issuer.create(initial, 0), proxy);
        Bootloader deployed = Bootloader(otherNonce);
        assertEq(abi.encode(deployed.signers()), abi.encode(initial));
        assertEq(deployed.updateNonce(), 0);
    }

    function testSaltNonceWorksForSignedFirstUse() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        address predicted = issuer.getAddress(initial, 5);
        bytes memory setup = _setup(_one(_aa()));
        bytes[] memory calls = _migration(implementation, setup);
        bytes memory approval = _sig(OWNER_KEY, _bootHash(predicted, address(this), initial, 0, calls));
        assertEq(issuer.createAccount(initial, 5, calls, approval), predicted);
        assertEq(AccountModular(payable(predicted)).implementation(), implementation);
        assertEq(AccountModular(payable(predicted)).updateNonce(), 1);
    }

    function testCreate2InputsAreExactlyProxyCoreAndInitialList() public {
        Signer memory initial = _ecdsa(owner);
        bytes memory init = bytes.concat(
            vm.getCode("ERC1967Proxy.sol:ERC1967Proxy"),
            abi.encode(address(core), abi.encodeCall(Bootloader.initializeBootloader, _list(initial)))
        );
        assertEq(proxy, vm.computeCreate2Address(0, keccak256(init), address(issuer)));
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
        address deployed = adapter.createAccount(_list(initial), 0, calls, signature);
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
        adapter4337.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapter4337.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(creator);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAccount(_list(initial), 0, _migration(target, setup), signature);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), signature);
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
        issuer.createAccount(_list(initial), 0, _migration(target, setup), "");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), wrongKey);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(nextImplementation, setup), approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, changedInit), approval);
        vm.prank(other);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), approval);
        vm.chainId(block.chainid + 1);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), approval);
        _empty();
    }

    function _rejectSetup(address target, bytes memory initData, bytes4 reason) private {
        Signer memory initial = _ecdsa(owner);
        bytes memory approval = _approval(address(this), target, initData);
        vm.expectRevert(reason);
        issuer.createAccount(_list(initial), 0, _migration(target, initData), approval);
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
        assertEq(issuer.createAccount(_list(initial), 0, _migration(target, setup), approval), proxy);
        bytes32 original = account.initialAuthority();
        _signed(_updates(_code(nextImplementation, "")), OWNER_KEY);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAccount(_list(initial), 0, _migration(target, setup), approval);
        bytes memory aa = _approval(address(adapter4337), target, setup);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapter4337.createAccount(_list(initial), 0, _migration(target, setup), aa);
        bytes memory frames = _approval(address(adapterFrames), target, setup);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAccount(_list(initial), 0, _migration(target, setup), frames);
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
                FactoryAdapter.createAccount, (_list(initial), 0, _migration(implementation, invalid), signature)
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
