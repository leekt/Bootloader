// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {BatchExecution} from "../src/examples/BatchExecution.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {Transport} from "../src/examples/transports/Transport.sol";
import {BatchTransport} from "../src/examples/transports/BatchTransport.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {Transport7710} from "../src/examples/transports/Transport7710.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {DelegationSetup, IMetaMask} from "./helpers/DelegationSetup.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

/// @dev An independent transport. The installing owner explicitly authorizes a second caller for batches.
contract CustomTransport is BatchTransport {
    address private immutable CALLER;

    constructor(address caller) {
        CALLER = caller;
    }

    function context() external view returns (address, address, bytes32) {
        return (address(this), msg.sender, keccak256(abi.encode(_signers())));
    }

    function executeAsSelf(bytes32 mode, bytes calldata execution) external onlyDelegateCall {
        _authorizeExecution();
        IERC7821(address(this)).execute(mode, execution);
    }

    function _authorizeExecution() internal view override {
        require(msg.sender == CALLER, Unauthorized());
    }
}

abstract contract ModularSetup is FrameSetup {
    function _assertState(uint256 nonce) internal view {
        assertEq(_target(), implementation);
        assertEq(issuer.getAddress(_list(_ecdsa(owner)), 0), proxy);
        assertEq(account.updateNonce(), nonce);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        assertEq(account.authorityHash(), keccak256(abi.encode(implementation, nonce, _list(_ecdsa(owner)))));
    }
}

contract ModularRecoveryTest is ModularSetup {
    function testUninstallLastRouteAndRestoreWithCurrentSigner() public {
        _direct();
        bytes[] memory install = _updates(_install(_frames()));
        bytes memory sig = _sig(OWNER_KEY, _updateHash(account, install, DEADLINE));
        account.execute(OPDATA, _signedData(install, DEADLINE, sig));
        _sender(_remove(moduleFrames));
        _assertState(3);
        Request memory request = _request("", _mark(), OWNER_KEY);
        bytes memory cause =
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, TransportFrames.verifyFrame.selector);
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, cause));
        this.processFrame(request);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(install, DEADLINE, sig));
        _manage(_install(_frames()));
        _sender(_mark());
        _assertState(4);
    }
}

contract ModularPermissionsTest is ModularSetup {
    function setUp() public override {
        super.setUp();
        _direct();
    }

    function _custom(address caller) private returns (AccountModular.Transport memory) {
        address module = _deploy("AccountModular.t.sol:CustomTransport", abi.encode(caller));
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = CustomTransport.context.selector;
        return AccountModular.Transport(module, selectors, caller);
    }

    function _reject(bytes memory call, bytes memory reason) private {
        bytes32 state = account.authorityHash();
        bytes[] memory change = _updates(call);
        bytes memory sig = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        vm.expectRevert(reason);
        account.execute(OPDATA, _signedData(change, DEADLINE, sig));
        assertEq(account.authorityHash(), state);
    }

    function testThirdPartyTransportCanBeAddedAndRemoved() public {
        AccountModular.Transport memory config = _custom(other);
        vm.prank(owner);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.installTransport(config);
        _manage(_install(config));
        _assertState(2);
        assertEq(abi.encode(account.transport(config.module)), abi.encode(config));
        assertEq(account.transportFor(CustomTransport.context.selector), config.module);
        assertEq(account.executorFor(other), config.module);
        vm.prank(other);
        (address sender, address caller, bytes32 keys) = CustomTransport(proxy).context();
        assertEq(sender, proxy);
        assertEq(caller, other);
        assertEq(keys, account.signerHash());
        bytes memory mark = _mark();
        vm.prank(other);
        (bool ok,) = proxy.call(mark);
        assertTrue(ok);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.removeTransport(config.module);
        _manage(_remove(config.module));
        _assertState(3);
        assertEq(account.transportFor(CustomTransport.context.selector), address(0));
        assertEq(account.executorFor(other), address(0));
        vm.prank(other);
        (ok,) = proxy.call(mark);
        assertFalse(ok);
        assertEq(marker.hits(), 1);
    }

    function testSelectorOnlyTransportCanCallNativeExecute() public {
        AccountModular.Transport memory config = _custom(other);
        config.selectors[0] = CustomTransport.executeAsSelf.selector;
        config.executor = address(0);
        _manage(_install(config));
        assertEq(account.executorFor(other), address(0));
        assertEq(account.executorFor(proxy), address(0));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        bytes memory batch = abi.encode(calls);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute(BASIC, batch);
        vm.expectRevert(Transport.Unauthorized.selector);
        CustomTransport(proxy).executeAsSelf(BASIC, batch);
        vm.expectCall(proxy, abi.encodeCall(IERC7821.execute, (BASIC, batch)), 1);
        vm.prank(other);
        CustomTransport(proxy).executeAsSelf(BASIC, batch);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        _assertState(2);
    }

    function testExecutorOnlyModuleHasNoSelectorRouteAndCanBeRemoved() public {
        AccountModular.Transport memory config = _custom(other);
        config.selectors = new bytes4[](0);
        config.executor = address(0);
        _reject(_install(config), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        config.executor = other;
        _manage(_install(config));
        assertEq(abi.encode(account.transport(config.module)), abi.encode(config));
        _reject(
            abi.encodeCall(AccountModular.setTransportExecutor, (config.module, address(0))),
            abi.encodeWithSelector(AccountModular.InvalidTransport.selector)
        );
        assertEq(account.executorFor(other), config.module);
        assertEq(account.transportFor(CustomTransport.context.selector), address(0));
        vm.prank(other);
        (bool success,) = proxy.call(_mark());
        assertTrue(success);
        assertEq(marker.hits(), 1);
        _manage(_remove(config.module));
        assertEq(account.transport(config.module).module, address(0));
        assertEq(account.executorFor(other), address(0));
        _assertState(3);
    }

    function testOwnerApprovalBindsModuleAddressSelectorsAndCaller() public {
        AccountModular.Transport memory config = _custom(other);
        bytes[] memory change = _updates(_install(config));
        bytes memory approval = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        config.executor = owner;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(_updates(_install(config)), DEADLINE, approval));
        config.executor = other;
        config.selectors[0] = 0x01234567;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(_updates(_install(config)), DEADLINE, approval));
        config.selectors[0] = CustomTransport.context.selector;
        config.module = moduleFrames;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(_updates(_install(config)), DEADLINE, approval));
        config.module = other;
        _reject(_install(config), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        _assertState(1);
        account.execute(OPDATA, _signedData(change, DEADLINE, approval));
        _assertState(2);
    }

    function testNoSelectorOrExecutorTakeoverAndNoPartialRoutes() public {
        _manage(_install(_aa()));
        AccountModular.Transport memory config = _custom(other);
        config.selectors = new bytes4[](2);
        config.selectors[0] = CustomTransport.context.selector;
        config.selectors[1] = IAccount.validateUserOp.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = account.removeTransport.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = account.setTransportExecutor.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = account.transportExecutor.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = account.updateSigners.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = account.checkSigners.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = account.signers.selector;
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[1])
        );
        config.selectors[1] = config.selectors[0];
        _reject(
            _install(config), abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, config.selectors[0])
        );
        config.selectors[1] = bytes4(0x01234567);
        config.executor = proxy;
        _reject(_install(config), abi.encodeWithSelector(AccountModular.ExecutorUnavailable.selector, proxy));
        assertEq(account.executorFor(proxy), address(0));
        config.executor = EP;
        _reject(_install(config), abi.encodeWithSelector(AccountModular.ExecutorUnavailable.selector, EP));
        _reject(_install(_aa()), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        _reject(_remove(config.module), abi.encodeWithSelector(AccountModular.InvalidTransport.selector));
        assertEq(account.transportFor(CustomTransport.context.selector), address(0));
        assertEq(account.executorFor(EP), module4337);
        _assertState(2);
        _receipt(_ordinary(), true);
    }

    function testRoutesFollowTheAddressAndRemovalNeedsNoModuleCall() public {
        AccountModular.Transport memory config = _custom(other);
        _manage(_install(config));
        // A different runtime at the approved address still receives the route.
        vm.etch(config.module, bytes.concat(config.module.code, hex"00"));
        (address sender,,) = CustomTransport(proxy).context();
        assertEq(sender, proxy);
        vm.etch(config.module, "");
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        CustomTransport(proxy).context();
        _manage(_remove(config.module));
        _assertState(3);
        assertEq(account.executorFor(other), address(0));
    }

    function testInstallRequiresCurrentSignerAfterRotation() public {
        bytes[] memory change = _updates(_install(_aa()));
        bytes memory stale = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        _manage(_proven(other, OTHER_KEY));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(change, DEADLINE, stale));
        _signed(_updates(_install(_aa())), OTHER_KEY);
        assertEq(account.updateNonce(), 3);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        assertEq(_target(), implementation);
    }
}

contract ModularValidationTest is ModularSetup {
    function setUp() public override {
        super.setUp();
        _direct(_aa());
    }

    function testInstallationSurvivesRevertingApplication() public {
        bytes memory fail = abi.encodeCall(marker.fail, ());
        vm.expectCall(address(marker), fail, 1);
        _receipt(_update(_single(1, _install(_frames())), _app(fail), OWNER_KEY), false);
        _assertState(2);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(ep.getNonce(proxy, 0), 1);
    }

    function testRejectedInstallDuringValidationSkipsApplication() public {
        AccountModular.Transport memory invalid = _frames();
        invalid.executor = EP;
        PackedUserOperation memory op = _update(_single(1, _install(invalid)), _mark(), OWNER_KEY);
        bytes memory reason = abi.encodeWithSelector(AccountModular.ExecutorUnavailable.selector, EP);
        vm.expectCall(address(marker), abi.encodeCall(marker.mark, ()), 0);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", reason));
        _handle(op);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        assertEq(account.transport(moduleFrames).module, address(0));
        assertEq(account.executorFor(EP), module4337);
        assertEq(ep.getNonce(proxy, 0), 0);
        _assertState(1);
    }

    function testSharedModuleKeepsIndependentRoutesAndSignersPerProxy() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](1);
        configs[0] = _aa();
        Signer memory initial = _ecdsa(other);
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(initial))), configs));
        bytes memory sig = _sig(OTHER_KEY, _installationHash(address(this), initial, implementation, init));
        address second = issuer.createAndMigrateWithSig(_list(initial), 0, _migration(implementation, init), sig);
        AccountModular otherAccount = AccountModular(payable(second));
        assertNotEq(proxy, second);
        _manage(_remove(module4337));
        _assertState(2);
        assertEq(account.executorFor(EP), address(0));
        assertEq(otherAccount.executorFor(EP), module4337);
        assertEq(otherAccount.signerHash(), keccak256(abi.encode(_list(initial))));
        assertEq(otherAccount.updateNonce(), 1);
        vm.deal(second, 5 ether);
        PackedUserOperation memory op = _op(second, "", _mark());
        op.signature = _sig(OTHER_KEY, _executionHash(op, otherAccount.authorityHash()));
        _receipt(op, true);
        assertEq(marker.lastCaller(), second);
    }

    function testPendingUserOpBlocksAnotherInstalledExecutor() public {
        _manage(_install(_frames()));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(this), 0, abi.encodeCall(this.checkPendingExecutor, ()));
        PackedUserOperation memory op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
        vm.expectCall(address(this), calls[0].callData, 1);
        _receipt(op, true);
        assertEq(marker.hits(), 0);
        _sender(_mark());
        assertEq(marker.hits(), 1);
    }

    function checkPendingExecutor() external {
        require(msg.sender == proxy);
        bytes memory call = _mark();
        vm.prank(proxy);
        (bool ok, bytes memory reason) = proxy.call(call);
        assertFalse(ok);
        assertEq(reason, abi.encodeWithSelector(AccountModular.PendingExecution.selector));
    }

    function testRemovingValidatingRouteRequiresEmptyApplication() public {
        bytes memory removal = _single(1, _remove(module4337));
        PackedUserOperation memory bad = _update(removal, _mark(), OWNER_KEY);
        bytes memory reason = abi.encodeWithSelector(BatchExecution.InvalidApplication.selector);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", reason));
        _handle(bad);
        _assertState(1);
        assertEq(marker.hits(), 0);
        assertEq(ep.getNonce(proxy, 0), 0);
        _receipt(_update(removal, "", OWNER_KEY), true);
        assertEq(account.executorFor(EP), address(0));
        _assertState(2);
    }

    function testPendingUserOpBlocksTransportRemovalAndBundleRollsBack() public {
        PackedUserOperation memory first = _ordinary();
        PackedUserOperation memory second = _op(proxy, "", "");
        second.nonce++;
        _authorize(second, _single(1, _remove(module4337)), OWNER_KEY);
        bytes memory reason = abi.encodeWithSelector(AccountModular.PendingExecution.selector);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 1, "AA23 reverted", reason));
        _bundle(first, second);
        _assertState(1);
        assertEq(marker.hits(), 0);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(account.executorFor(EP), module4337);
    }

    function testLaterInvalidApprovalRollsBackInstalledRoutes() public {
        PackedUserOperation memory first = _update(_single(1, _install(_frames())), "", OWNER_KEY);
        PackedUserOperation memory second = _op(proxy, "", _mark());
        second.nonce++;
        // The second operation needs a fresh signature against the newly installed route set.
        second.signature = _sig(OWNER_KEY, _executionHash(second, account.authorityHash()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 1, "AA24 signature error"));
        _bundle(first, second);
        _assertState(1);
        assertEq(account.executorFor(proxy), address(0));
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);

        bytes32 installed = keccak256(abi.encode(implementation, uint256(2), _list(_ecdsa(owner))));
        second.signature = _sig(OWNER_KEY, _executionHash(second, installed));
        _bundle(first, second);
        _assertState(2);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(ep.getNonce(proxy, 0), 2);
        assertEq(marker.hits(), 1);
    }

    function testStaleUserOpDoesNotReviveAfterReinstall() public {
        PackedUserOperation memory stale = _ordinary();
        _manage(_remove(module4337));
        _manage(_install(_aa()));
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(stale);
        _receipt(_ordinary(), true);
        _assertState(3);
    }
}

contract ModularIntegrationTest is ModularSetup, DelegationSetup {
    function testAllThreeTransportsShareOneSignerButCheckTheirOwnCallers() public {
        _deployManager();
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](3);
        configs[0] = _aa();
        configs[1] = _frames();
        configs[2] = TransportConfigs.erc7710(module7710);
        _installInitial(configs);
        assertEq(account.executorFor(address(MM)), module7710);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        _receipt(_ordinary(), true);
        // An empty delegation chain is MetaMask's self-authorized callback to the redeemer.
        bytes memory redeem = _redemption(abi.encode(new IMetaMask.Delegation[](0)), BASIC, abi.encode(calls));
        vm.expectCall(module7710, abi.encodePacked(Transport7710.executeFromExecutor.selector), 1);
        vm.expectCall(moduleFrames, abi.encodePacked(IERC7821.execute.selector), 0);
        _sender(redeem);
        _sender(_mark());
        assertEq(marker.hits(), 3);
        assertEq(marker.lastCaller(), proxy);
        _assertState(1);

        _sender(_remove(moduleFrames));
        assertEq(account.executorFor(proxy), address(0));
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), address(0));
        _assertState(2);
        vm.prank(proxy);
        account.execute(BASIC, abi.encode(calls));
        assertEq(marker.hits(), 4);
        assertEq(marker.lastCaller(), proxy);

        _manage(_remove(module7710));
        _assertState(3);
        assertEq(account.executorFor(address(MM)), address(0));
        assertEq(account.transportFor(Transport7710.redeemDelegations.selector), address(0));
        vm.expectRevert(
            abi.encodeWithSelector(
                AccountModular.SelectorUnavailable.selector, Transport7710.executeFromExecutor.selector
            )
        );
        vm.prank(address(MM));
        Transport7710(proxy).executeFromExecutor(BASIC, abi.encode(calls));
        _manage(_install(TransportConfigs.erc7710(module7710)));
        _receipt(_ordinary(), true);
        _assertState(4);
    }

    function testSignedFirstUseBindsAllRoutesAndFailedInstallRollsBackDeployment() public {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](2);
        configs[0] = _aa();
        configs[1] = _frames();
        bytes memory sig = _approval(address(this), implementation, _setup(configs));
        configs[1].executor = owner;
        bytes memory forged = _setup(configs);
        Signer memory initial = _ecdsa(owner);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(implementation, forged), sig);
        assertEq(proxy.code.length, 0);
        configs[1] = configs[0];
        bytes memory duplicate = _setup(configs);
        sig = _approval(address(this), implementation, duplicate);
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, _migration(implementation, duplicate), sig);
        assertEq(proxy.code.length, 0);
        configs[1] = _frames();
        _installInitial(configs);
        _assertState(1);
    }

    function testModularDeploymentThroughFrames() public {
        Request memory req = _request(_deployment(), _mark(), OWNER_KEY);
        (bool success,) = this.processFrame(req);
        assertTrue(success);
        _assertState(1);
        assertEq(marker.hits(), 1);
        assertEq(account.transportFor(IAccount.validateUserOp.selector), address(0));
    }

    function testUpgradePreservesAllRoutesAndCanStillRemoveModules() public {
        _direct(_aa(), _frames());
        _receipt(_update(_single(1, _code(nextImplementation, "")), _mark(), OWNER_KEY), true);
        assertEq(_target(), nextImplementation);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        _sender(_mark());
        _sender(_remove(module4337));
        assertEq(account.updateNonce(), 3);
        assertEq(account.transportFor(IAccount.validateUserOp.selector), address(0));
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(marker.hits(), 2);
    }

    function testModulesCannotBeUsedAsAccountImplementations() public {
        address[3] memory modules = [module4337, moduleFrames, module7710];
        Signer memory initial = _ecdsa(owner);
        bytes memory setup = _activate(initial);
        for (uint256 i; i < modules.length; ++i) {
            bytes memory approval = _approval(address(this), modules[i], setup);
            vm.expectRevert();
            issuer.createAndMigrateWithSig(_list(initial), 0, _migration(modules[i], setup), approval);
            assertEq(proxy.code.length, 0);
        }
        _direct();
        for (uint256 i; i < modules.length; ++i) {
            bytes[] memory change = _updates(_code(modules[i], ""));
            bytes memory signature = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
            vm.expectRevert();
            account.execute(OPDATA, _signedData(change, DEADLINE, signature));
            _assertState(1);
        }
    }

    function testTransportEntryMethodsRejectCallsOutsideTheProxy() public {
        PackedUserOperation memory op = _op(module4337, "", _mark());
        vm.prank(EP);
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport4337(module4337).validateUserOp(op, bytes32(0), 0);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Transport.Unauthorized.selector);
        TransportFrames(moduleFrames).verifyFrame(bytes32(0));
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(module7710).executeFromExecutor(BASIC, "");
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(module7710).redeemDelegations(new bytes[](0), new bytes32[](0), new bytes[](0));
        vm.prank(EP);
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport4337(module4337).execute(BASIC, "");
    }
}
