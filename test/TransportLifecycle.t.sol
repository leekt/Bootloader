// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ISenderCreator} from "account-abstraction/interfaces/ISenderCreator.sol";
import {SignerLib} from "../src/auth/Signer.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

/// @notice One proxy, one implementation, three transport configurations.
contract ModularLifecycleTest is FrameSetup {
    function testAddFramesAndRemove4337WithoutChangingImplementation() public {
        bytes32 expectedSigner = keccak256(abi.encode(_list(_ecdsa(owner))));
        bytes memory batch = _mark();
        PackedUserOperation memory first = _firstOp();
        assertEq(proxy.code.length, 0);
        vm.expectCall(address(ep.senderCreator()), abi.encodeCall(ISenderCreator.createSender, first.initCode));
        vm.expectCall(address(adapter4337), abi.encodePacked(FactoryAdapter.createAndMigrateWithSig.selector));
        vm.expectCall(address(issuer), abi.encodePacked(issuer.createAndMigrateWithSig.selector));
        vm.expectCall(module4337, abi.encodePacked(IAccount.validateUserOp.selector));
        _receipt(first, true);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        Request memory unavailable = _request("", batch, OWNER_KEY);
        bytes memory cause =
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, TransportFrames.verifyFrame.selector);
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, cause));
        this.processFrame(unavailable);
        assertEq(vm.getNonce(proxy), unavailable.nonce);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.executorFor(proxy), address(0));
        _stage(1, expectedSigner, "ERC-4337");

        // The signed transition lives entirely in validation. The application calldata is empty.
        _receipt(_update(_single(1, _install(_frames())), "", OWNER_KEY), true);
        _receipt(_ordinary(), true);
        assertEq(marker.hits(), 2);
        _sender(batch);
        assertEq(marker.hits(), 3);
        assertEq(marker.lastCaller(), proxy);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(account.executorFor(proxy), address(0));
        _stage(2, expectedSigner, "ERC-4337 + Frames (modeled)");

        // Remove the ERC-4337 routes by SENDER, then sign a fresh frame.
        _sender(_remove(module4337));
        _sender(batch);
        assertEq(marker.hits(), 4);
        assertEq(marker.lastCaller(), proxy);
        _assertRemoved();
        assertEq(account.executorFor(EP), address(0));
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        _stage(3, expectedSigner, "Frames (modeled)");
    }

    function _assertRemoved() private {
        PackedUserOperation memory fresh = _ordinary();
        assertEq(fresh.nonce, ep.getNonce(proxy, 0));
        bytes32 digest = _executionHash(fresh, account.authorityHash());
        bytes memory signature = _raw(OWNER_KEY, digest);
        assertEq(fresh.signature, _pack(signature));
        assertTrue(SignerLib.verify(_ecdsa(owner), digest, signature));
        assertEq(account.transportFor(IAccount.validateUserOp.selector), address(0));
        bytes memory cause =
            abi.encodeWithSelector(AccountModular.SelectorUnavailable.selector, IAccount.validateUserOp.selector);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOpWithRevert.selector, 0, "AA23 reverted", cause));
        _handle(fresh);
        assertEq(ep.getNonce(proxy, 0), fresh.nonce);
        assertEq(marker.hits(), 4);
    }

    function _stage(uint256 epoch, bytes32 expectedSigner, string memory transports) private view {
        assertEq(address(account), issuer.getAddress(_list(_ecdsa(owner)), 0));
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), epoch);
        assertEq(keccak256(abi.encode(account.signers())), expectedSigner);
        assertEq(account.signerHash(), expectedSigner);
        assertEq(account.authorityHash(), keccak256(abi.encode(implementation, epoch, _list(_ecdsa(owner)))));
        assertEq(address(account.signers()[0].verifier), address(ecdsaVerifier));
        assertEq(account.signers()[0].key, abi.encodePacked(owner));
        console2.log("Available transports", transports);
        console2.log("Proxy", proxy);
        console2.log("Implementation", _target());
        console2.log("Signer hash");
        console2.logBytes32(expectedSigner);
        console2.log("Update nonce", epoch);
    }
}
