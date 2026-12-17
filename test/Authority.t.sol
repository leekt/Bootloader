// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bootloader} from "../src/Bootloader.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract SharedAuthorityTest is AccountSetup {
    function testGenesisSignsInstallationAndSuccessorSignsFirstUserOp() public {
        Signer memory initial = _ecdsa(other);
        Signer memory next = _ecdsa(owner);
        proxy = issuer.getAddress(_list(initial), 0);
        account = AccountModular(payable(proxy));
        vm.deal(proxy, 5 ether);
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), _list(initial)));

        bytes memory proof = _raw(OWNER_KEY, _proofDigest(state, next));
        bytes memory setup = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(next))), _one(_aa())));
        bytes[] memory calls = new bytes[](2);
        calls[0] = abi.encodeCall(Bootloader.setSigners, (_list(next), _proofs(proof)));
        calls[1] = abi.encodeCall(Bootloader.migrate, (implementation, setup));
        bytes memory approval = _sig(OTHER_KEY, _bootHash(proxy, address(adapter4337), initial, 0, calls));
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(FactoryAdapter.createAndMigrateWithSig, (_list(initial), 0, calls, approval))
        );
        PackedUserOperation memory op = _op(proxy, initCode, _mark());
        state = keccak256(abi.encode(implementation, uint256(2), _list(next)));
        op.signature = _sig(OWNER_KEY, _executionHash(op, state));
        _receipt(op, true);
        assertEq(account.authorityHash(), state);
        assertEq(account.initialAuthority(), state);
        assertEq(marker.hits(), 1);
    }

    function testOnlyTheExactOrderedUpdatesAreAuthorized() public {
        _direct(_aa());
        bytes memory keys = _proven(other, OTHER_KEY);
        bytes memory code = _code(nextImplementation, "");
        bytes[] memory pair = _updates(keys, code);
        bytes memory signature = _sig(OWNER_KEY, _updateHash(account, pair, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(_updates(keys), DEADLINE, signature));
        bytes[] memory reversed = _updates(code, keys);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(reversed, DEADLINE, signature));
        bytes memory signedReversed = _sig(OWNER_KEY, _updateHash(account, reversed, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        account.execute(OPDATA, _signedData(reversed, DEADLINE, signedReversed));
        assertEq(account.updateNonce(), 1);
        account.execute(OPDATA, _signedData(pair, DEADLINE, signature));
        assertEq(account.updateNonce(), 3);
        assertEq(_target(), nextImplementation);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(pair, DEADLINE, signature));
    }

    function testSignedRouteRequiresAnUpdateAndExpiryIsNotPartOfFirstUse() public {
        vm.warp(DEADLINE + 1);
        _direct(_aa());
        bytes[] memory upgrade = _updates(_code(nextImplementation, ""));
        bytes memory approval = _sig(OWNER_KEY, _updateHash(account, upgrade, DEADLINE));
        vm.expectRevert(AccountUpdates.Expired.selector);
        account.execute(OPDATA, _signedData(upgrade, DEADLINE, approval));
        bytes[] memory app = _updates(_mark());
        uint256 expiry = block.timestamp + 10;
        bytes memory signedApp = _sig(OWNER_KEY, _updateHash(account, app, expiry));
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        account.execute(OPDATA, _signedData(app, expiry, signedApp));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.updateImplementation(nextImplementation, "");
        assertEq(marker.hits(), 0);
        assertEq(account.updateNonce(), 1);
    }

    function testApprovalCannotReviveWhenImplementationAndSignersAreRestored() public {
        _direct(_aa());
        bytes[] memory first = _updates(_code(nextImplementation, ""));
        bytes memory signature = _sig(OWNER_KEY, _updateHash(account, first, DEADLINE));
        _receipt(_update(_single(1, first[0]), "", OWNER_KEY), true);
        _signed(_updates(_code(implementation, "")), OWNER_KEY);
        assertEq(_target(), implementation);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(first, DEADLINE, signature));
        assertEq(account.updateNonce(), 3);
    }
}
