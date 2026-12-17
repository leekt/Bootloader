// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract BootloaderExecutionTest is AccountSetup {
    Bootloader private boot;

    function setUp() public override {
        _base();
        _setup4337();
        boot = Bootloader(proxy);
    }

    function _only(bytes memory data) private pure returns (bytes[] memory calls) {
        calls = new bytes[](1);
        calls[0] = data;
    }

    function _rotate(address current, uint256 nonce, uint256 nextKey) private view returns (bytes memory) {
        Signer memory next = _ecdsa(vm.addr(nextKey));
        bytes32 state = keccak256(abi.encode(address(core), nonce, _list(_ecdsa(current))));
        bytes memory proof = _raw(nextKey, _proofDigest(state, next));
        return abi.encodeCall(Bootloader.setSigners, (_list(next), _proofs(proof)));
    }

    function _approve(uint256 key, uint256 nonce, bytes[] memory calls) private view returns (bytes memory) {
        return _sig(key, _bootHash(proxy, address(this), _ecdsa(vm.addr(key)), nonce, calls));
    }

    function _onBootloader(address current, uint256 nonce) private view {
        assertEq(_target(), address(core));
        assertEq(boot.updateNonce(), nonce);
        assertEq(abi.encode(boot.signers()), abi.encode(_list(_ecdsa(current))));
        assertEq(issuer.getAddress(_list(_ecdsa(owner)), 0), proxy);
    }

    function _signerOnly() private {
        bytes[] memory calls = _only(_rotate(owner, 0, OTHER_KEY));
        bytes memory signature = _approve(OWNER_KEY, 0, calls);
        assertEq(issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, calls, signature), proxy);
        _onBootloader(other, 1);
    }

    function testSignerOnlyThenSuccessorMigratesAndSignsFreshUserOp() public {
        _signerOnly();
        Signer memory next = _ecdsa(other);
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(next))), _one(_aa())));
        bytes[] memory calls = _migration(implementation, init);
        address relay = address(0x1234);
        bytes32 digest = _bootHash(proxy, relay, next, 1, calls);
        bytes memory signature = _sig(OTHER_KEY, digest);
        bytes memory oldKey = _sig(OWNER_KEY, digest);

        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, calls, signature);
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.execute(OPDATA, _bootData(relay, calls, signature));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(address(this), calls, signature));
        vm.prank(relay);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(relay, calls, oldKey));
        _onBootloader(other, 1);

        vm.prank(relay);
        boot.execute(OPDATA, _bootData(relay, calls, signature));
        assertEq(_target(), implementation);
        bytes32 state = keccak256(abi.encode(implementation, uint256(2), _list(next)));
        assertEq(account.initialAuthority(), state);
        assertEq(account.authorityHash(), state);
        PackedUserOperation memory op = _op(proxy, "", _mark());
        op.signature = _sig(OTHER_KEY, _executionHash(op, state));
        _receipt(op, true);
        assertEq(marker.lastCaller(), proxy);
        assertEq(account.updateNonce(), 2);
    }

    function testInitializationCannotRunAgainAndOnlySelfCanWrite() public {
        _signerOnly();
        Signer memory initial = _ecdsa(owner);
        vm.prank(address(issuer));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.initializeBootloader(_list(initial));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.setSigners(_list(initial), _proofs(""));
        vm.expectRevert(Bootloader.Unauthorized.selector);
        boot.migrate(implementation, _activate(initial));
        _onBootloader(other, 1);
    }

    function testRestoredSignerCannotReplayOldCallsOrProof() public {
        bytes[] memory first = _only(_rotate(owner, 0, OTHER_KEY));
        bytes memory spent = _approve(OWNER_KEY, 0, first);
        bytes[] memory migration = _migration(implementation, _activate(_ecdsa(owner)));
        bytes memory stale = _approve(OWNER_KEY, 0, migration);
        issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, first, spent);
        bytes[] memory restore = _only(_rotate(other, 1, OWNER_KEY));
        boot.execute(OPDATA, _bootData(address(this), restore, _approve(OTHER_KEY, 1, restore)));
        _onBootloader(owner, 2);

        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(address(this), first, spent));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(address(this), migration, stale));
        bytes memory fresh = _approve(OWNER_KEY, 2, first);
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
        boot.execute(OPDATA, _bootData(address(this), first, fresh));
        _onBootloader(owner, 2);
        boot.execute(OPDATA, _bootData(address(this), migration, _approve(OWNER_KEY, 2, migration)));
        assertEq(account.updateNonce(), 3);
    }

    function testPairBindsBothCallsAndRollsBackOnSetupFailure() public {
        _signerOnly();
        bytes[] memory calls = new bytes[](2);
        calls[0] = _rotate(other, 1, OWNER_KEY);
        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, _activate(_ecdsa(owner))));
        bytes memory approval = _approve(OTHER_KEY, 1, calls);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(address(this), _only(calls[0]), approval));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(address(this), _only(calls[1]), approval));
        bytes memory correct = calls[1];
        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, _activate(_ecdsa(other))));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        boot.execute(OPDATA, _bootData(address(this), calls, approval));

        bytes memory wrongSetup = _approve(OTHER_KEY, 1, calls);
        vm.expectRevert(AccountUpdates.InvalidSetup.selector);
        boot.execute(OPDATA, _bootData(address(this), calls, wrongSetup));
        _onBootloader(other, 1);
        calls[1] = correct;
        boot.execute(OPDATA, _bootData(address(this), calls, approval));
        assertEq(account.updateNonce(), 3);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
    }

    function testPairedSetupFailureUnwindsCreationAndAllowsRetry() public {
        Signer memory initial = _ecdsa(owner);
        bytes[] memory calls = new bytes[](2);
        calls[0] = _rotate(owner, 0, OTHER_KEY);
        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, _activate(initial)));
        bytes memory approval = _approve(OWNER_KEY, 0, calls);
        vm.expectRevert(AccountUpdates.InvalidSetup.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, calls, approval);
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));

        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, _activate(_ecdsa(other))));
        assertEq(issuer.createAndMigrateWithSig(_list(initial), 0, calls, _approve(OWNER_KEY, 0, calls)), proxy);
        assertEq(account.updateNonce(), 2);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
    }

    function testSignedCallsAreLimitedToOrderedBootloaderActions() public {
        _signerOnly();
        bytes memory rotation = _rotate(other, 1, OWNER_KEY);
        bytes memory migration = abi.encodeCall(Bootloader.migrate, (implementation, _activate(_ecdsa(other))));
        _reject(new bytes[](0));
        _reject(_only(abi.encodeCall(Bootloader.initializeBootloader, _list(_ecdsa(other)))));
        _reject(_only(abi.encodeCall(Bootloader.execute, (OPDATA, _bootData(address(this), _only(rotation), "")))));
        _reject(_only(_mark()));
        bytes[] memory calls = new bytes[](2);
        calls[0] = migration;
        calls[1] = rotation;
        _reject(calls);
        calls[0] = rotation;
        _reject(calls);
        calls[0] = migration;
        calls[1] = migration;
        _reject(calls);
        calls = new bytes[](3);
        calls[0] = rotation;
        calls[1] = migration;
        calls[2] = _mark();
        _reject(calls);
        _onBootloader(other, 1);
        assertEq(marker.hits(), 0);
    }

    function _reject(bytes[] memory calls) private {
        bytes memory signature = _approve(OTHER_KEY, 1, calls);
        vm.expectRevert(Bootloader.InvalidCalls.selector);
        boot.execute(OPDATA, _bootData(address(this), calls, signature));
    }
}
