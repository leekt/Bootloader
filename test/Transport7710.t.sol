// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {IERC7579Execution, Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {BatchExecution} from "../src/examples/BatchExecution.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {Transport} from "../src/examples/transports/Transport.sol";
import {IERC7710Manager, Transport7710} from "../src/examples/transports/Transport7710.sol";
import {Marker} from "./helpers/AccountSetup.sol";
import {DelegationSetup, IMetaMask} from "./helpers/DelegationSetup.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

/// @dev Replay MetaMask v1.3.0's published deployments. No live RPC or mock manager.
contract Transport7710Test is FrameSetup, DelegationSetup {
    bytes32 private constant SINGLE = bytes32(0);
    bytes32 private constant TRY_SINGLE = hex"0001";
    bytes32 private constant TRY_BATCH = hex"0101";
    address private module1271;

    function setUp() public override {
        _base();
        _setup7710();
        _deployManager();
        _deployEnforcers();
        module1271 = _deploy("Transport1271.sol:Transport1271", "");
        _direct(TransportConfigs.erc7710(module7710), TransportConfigs.erc1271(module1271));
    }

    function _action(bytes memory data) private view returns (bytes memory) {
        return abi.encodePacked(address(marker), uint256(0), data);
    }

    function _selfRedemption(bytes32 mode, bytes memory execution) private pure returns (bytes memory) {
        return _redemption(abi.encode(new IMetaMask.Delegation[](0)), mode, execution);
    }

    function _setManager(address next) private view returns (bytes memory) {
        return abi.encodeCall(AccountModular.setTransportExecutor, (module7710, next));
    }

    function _assertManager(address expected) private view {
        assertEq(account.transportFor(Transport7710.redeemDelegations.selector), module7710);
        assertEq(account.transportFor(IERC7579Execution.executeFromExecutor.selector), module7710);
        assertEq(account.transport(module7710).executor, expected);
        assertEq(account.transportExecutor(module7710), expected);
        if (expected != address(0)) assertEq(account.executorFor(expected), module7710);
    }

    function testPublishedManagerAndAccountRoutes() public view {
        assertEq(Transport7710.redeemDelegations.selector, IERC7710Manager.redeemDelegations.selector);
        assertEq(Transport7710.executeFromExecutor.selector, IERC7579Execution.executeFromExecutor.selector);
        _assertManager(address(MM));
        assertEq(account.executorFor(proxy), address(0));
        assertEq(account.transportFor(IMetaMask.disableDelegation.selector), address(0));
        assertEq(EP.code.length, 0);
    }

    function testOnlySelfCanForwardEvenAnEmptyDelegationChain() public {
        bytes memory data = _selfRedemption(SINGLE, _action(abi.encodeCall(marker.mark, ())));
        vm.expectCall(address(MM), data, 0);
        vm.expectRevert(Transport.Unauthorized.selector);
        Address.functionCall(proxy, data);
        vm.prank(owner);
        vm.expectRevert(Transport.Unauthorized.selector);
        Address.functionCall(proxy, data);
        vm.prank(address(MM));
        vm.expectRevert(Transport.Unauthorized.selector);
        Address.functionCall(proxy, data);
        assertEq(marker.hits(), 0);
    }

    function testOnlyManagerCanExecuteAndOnlyThroughCallback() public {
        bytes memory execution = _action(abi.encodeCall(marker.mark, ()));
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, execution);
        vm.prank(proxy);
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, execution);
        bytes memory call = _mark();
        vm.prank(address(MM));
        (bool ok,) = proxy.call(call);
        assertFalse(ok);
        assertEq(marker.hits(), 0);
        vm.prank(address(MM));
        Transport7710(proxy).executeFromExecutor(SINGLE, execution);
        assertEq(marker.lastCaller(), proxy);
    }

    function testSignedReplacementAndRevocationAffectBothDirections() public {
        // Same published manager initcode, different salt for a distinct test deployment.
        bytes memory input = _managerInput();
        input[0] ^= 0x01;
        (bool ok, bytes memory result) = CREATE2_FACTORY.call(input);
        assertTrue(ok);
        address replacement = address(bytes20(result));
        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        bytes memory forward = _selfRedemption(SINGLE, action);

        vm.expectEmit(true, true, true, true, proxy);
        emit AccountModular.TransportExecutorChanged(module7710, address(MM), replacement);
        _manage(_setManager(replacement));
        _assertManager(replacement);
        assertEq(account.executorFor(address(MM)), address(0));
        vm.prank(address(MM));
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, action);
        vm.expectCall(replacement, forward, 1);
        vm.prank(proxy);
        Address.functionCall(proxy, forward);
        assertEq(marker.hits(), 1);

        _manage(_setManager(address(0)));
        _assertManager(address(0));
        assertEq(account.executorFor(replacement), address(0));
        vm.prank(replacement);
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, action);
        vm.prank(proxy);
        vm.expectRevert(Transport.Unauthorized.selector);
        Address.functionCall(proxy, forward);
        assertEq(marker.hits(), 1);

        _manage(_setManager(address(MM)));
        _assertManager(address(MM));
        assertEq(account.updateNonce(), 4);
        vm.prank(proxy);
        Address.functionCall(proxy, forward);
        assertEq(marker.hits(), 2);
    }

    function testManagerChangeRequiresAccountAuthorityAndExclusiveRoute() public {
        _setup4337();
        _manage(_install(_aa()));
        bytes32 before = account.authorityHash();
        vm.prank(address(MM));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.setTransportExecutor(module7710, address(0));
        vm.prank(owner);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.setTransportExecutor(module7710, other);
        vm.startPrank(proxy);
        vm.expectRevert(abi.encodeWithSelector(AccountModular.ExecutorUnavailable.selector, EP));
        account.setTransportExecutor(module7710, EP);
        vm.expectRevert(abi.encodeWithSelector(AccountModular.ExecutorUnavailable.selector, proxy));
        account.setTransportExecutor(module7710, proxy);
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        account.setTransportExecutor(module7710, other);
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        account.setTransportExecutor(module7710, module7710);
        vm.expectRevert(AccountModular.InvalidTransport.selector);
        account.setTransportExecutor(address(marker), module7710);
        vm.stopPrank();
        _assertManager(address(MM));
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.authorityHash(), before);
    }

    function testMissingManagerCodeBlocksBothDirectionsButNotRevocation() public {
        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        vm.etch(address(MM), "");
        vm.prank(address(MM));
        vm.expectRevert(Transport.Unauthorized.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, action);
        vm.prank(proxy);
        vm.expectRevert(Transport.Unauthorized.selector);
        Address.functionCall(proxy, _selfRedemption(SINGLE, action));
        _manage(_setManager(address(0)));
        _assertManager(address(0));
        assertEq(marker.hits(), 0);
    }

    function testOldPermissionStaysStaleAfterClearingAndRestoringManager() public {
        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation memory grant = _exactGrant(proxy, other, EXACT, action);
        grant.signature = _sig(OWNER_KEY, _typed(proxy, _delegationMessage(grant)));
        _manage(_setManager(address(0)));
        _manage(_setManager(address(MM)));
        vm.prank(other);
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        Address.functionCall(address(MM), _redemption(_context(grant), SINGLE, action));
        grant.signature = _sig(OWNER_KEY, _typed(proxy, _delegationMessage(grant)));
        vm.prank(other);
        Address.functionCall(address(MM), _redemption(_context(grant), SINGLE, action));
        assertEq(marker.hits(), 1);
    }

    function testDelegatorCanDisableOneGrantOnManager() public {
        bytes memory action = _action(abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation memory grant = _exactGrant(proxy, other, EXACT, action);
        grant.signature = _sig(OWNER_KEY, _typed(proxy, _delegationMessage(grant)));
        vm.prank(proxy);
        MM.disableDelegation(grant);
        vm.prank(other);
        vm.expectRevert(IMetaMask.CannotUseADisabledDelegation.selector);
        Address.functionCall(address(MM), _redemption(_context(grant), SINGLE, action));
        _assertManager(address(MM));
        assertEq(marker.hits(), 0);
    }

    function _otherWallet() private returns (address) {
        Signer memory signer = _ecdsa(other);
        AccountModular.Transport[] memory routes = new AccountModular.Transport[](2);
        routes[0] = TransportConfigs.erc7710(module7710);
        routes[1] = TransportConfigs.erc1271(module1271);
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(signer))), routes));
        bytes memory approval = _sig(OTHER_KEY, _installationHash(address(this), signer, implementation, init));
        return issuer.createAndMigrateWithSig(_list(signer), 0, _migration(implementation, init), approval);
    }

    function testFramesRedeemsAnotherAccountsExactBatchThroughSingleton() public {
        _setupFrames();
        _manage(_install(_frames()));
        address delegator = _otherWallet();
        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = calls[0];
        bytes memory batch = abi.encode(calls);
        IMetaMask.Delegation memory grant = _exactGrant(delegator, proxy, EXACT_BATCH, batch);
        grant.signature = _sig(OTHER_KEY, _typed(delegator, _delegationMessage(grant)));
        bytes memory redeem = _redemption(_context(grant), BASIC, batch);
        vm.prank(owner); // The named delegate is the proxy, not the key that signed the frame.
        vm.expectRevert(IMetaMask.InvalidDelegate.selector);
        Address.functionCall(address(MM), redeem);
        vm.expectCall(address(MM), redeem, 1);
        vm.expectCall(delegator, abi.encodeCall(IERC7579Execution.executeFromExecutor, (BASIC, batch)), 1);
        _sender(redeem);
        assertEq(marker.hits(), 2);
        assertEq(marker.lastCaller(), delegator);
        _sender(_setManager(address(0)));
        _assertManager(address(0));
        assertEq(AccountModular(payable(delegator)).transportExecutor(module7710), address(MM));
    }

    function testForwardingPreservesManagerValidationAndAtomicity() public {
        vm.prank(proxy);
        vm.expectRevert(IMetaMask.BatchDataLengthMismatch.selector);
        Transport7710(proxy).redeemDelegations(new bytes[](1), new bytes32[](0), new bytes[](1));
        bytes[] memory contexts = new bytes[](2);
        contexts[0] = abi.encode(new IMetaMask.Delegation[](0));
        contexts[1] = contexts[0];
        bytes[] memory actions = new bytes[](2);
        actions[0] = _action(abi.encodeCall(marker.mark, ()));
        actions[1] = _action(abi.encodeCall(marker.fail, ()));
        vm.expectCall(address(marker), abi.encodeCall(marker.mark, ()), 1);
        vm.prank(proxy);
        vm.expectRevert(Marker.Failed.selector);
        Transport7710(proxy).redeemDelegations(contexts, new bytes32[](2), actions);
        assertEq(marker.hits(), 0);
    }

    function testDefaultAndTryReturnDataInOrder() public {
        bytes memory single = _action(abi.encodeCall(marker.mark, ()));
        vm.prank(address(MM));
        bytes[] memory results = Transport7710(proxy).executeFromExecutor(SINGLE, single);
        assertEq(results.length, 1);
        vm.prank(address(MM));
        results = Transport7710(proxy).executeFromExecutor(SINGLE, _action(abi.encodeWithSignature("hits()")));
        assertEq(abi.decode(results[0], (uint256)), 1);

        Execution[] memory calls = new Execution[](2);
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.fail, ()));
        calls[1] = Execution(address(marker), 0, abi.encodeWithSignature("lastCaller()"));
        vm.expectEmit(false, false, false, true, proxy);
        emit Transport7710.TryExecuteUnsuccessful(0, abi.encodeWithSelector(Marker.Failed.selector));
        vm.prank(address(MM));
        results = Transport7710(proxy).executeFromExecutor(TRY_BATCH, abi.encode(calls));
        assertEq(results.length, 2);
        assertEq(results[0], abi.encodeWithSelector(Marker.Failed.selector));
        assertEq(abi.decode(results[1], (address)), proxy);
        vm.prank(address(MM));
        results = Transport7710(proxy).executeFromExecutor(TRY_SINGLE, _action(calls[0].callData));
        assertEq(results[0], abi.encodeWithSelector(Marker.Failed.selector));
    }

    function testManagerCannotReconfigureAccountOrExecuteInvalidTargets() public {
        bytes memory update = _single(1, _setManager(address(0)));
        vm.startPrank(address(MM));
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, abi.encodePacked(proxy, uint256(0), update));
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(TRY_SINGLE, new bytes(52));
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(SINGLE, new bytes(51));
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(bytes32(bytes1(0xff)), new bytes(52));
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(BASIC, abi.encode(new Execution[](0)));
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(proxy, 0, update);
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(TRY_BATCH, abi.encode(calls));
        calls[0] = Execution(address(marker), 0, abi.encodeCall(marker.mark, ()));
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        Transport7710(proxy).executeFromExecutor(BASIC, bytes.concat(abi.encode(calls), hex"00"));
        vm.stopPrank();
        _assertManager(address(MM));
        assertEq(account.updateNonce(), 1);
        assertEq(marker.hits(), 0);
    }

    function _managerOp(bytes memory request) private view returns (PackedUserOperation memory op) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(MM), 0, request);
        op = _op(proxy, "", abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls))));
        op.accountGasLimits = bytes32((uint256(480_000) << 128) | 500_000);
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
    }

    function testUserOpRedeemsFromDifferentAccountViaManagerBatchItem() public {
        _setup4337();
        _manage(_install(_aa()));
        address delegator = _otherWallet();
        vm.deal(delegator, 1 ether);
        uint256 before = owner.balance;
        bytes memory action = abi.encodePacked(owner, uint256(1 ether));
        IMetaMask.Delegation memory grant = _exactGrant(delegator, proxy, EXACT, action);
        grant.signature = _sig(OTHER_KEY, _typed(delegator, _delegationMessage(grant)));
        _receipt(_managerOp(_redemption(_context(grant), SINGLE, action)), true);
        assertEq(owner.balance, before + 1 ether);
        assertEq(delegator.balance, 0);
    }

    function testPendingUserOpBlocksManagerCallbackIntoSameAccount() public {
        _setup4337();
        _manage(_install(_aa()));
        PackedUserOperation memory op = _managerOp(_selfRedemption(SINGLE, _action(abi.encodeCall(marker.mark, ()))));
        vm.expectEmit(true, true, false, true, EP);
        emit IEntryPoint.UserOperationRevertReason(
            ep.getUserOpHash(op), proxy, op.nonce, abi.encodeWithSelector(AccountModular.PendingExecution.selector)
        );
        _receipt(op, false);
        assertEq(marker.hits(), 0);
    }
}
