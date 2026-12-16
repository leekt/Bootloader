// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bootloader} from "../src/Bootloader.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract UndeployedChainTest is AccountSetup {
    uint256 internal constant CHAIN_B = 8453;

    function setUp() public override {
        _base();
    }

    function testRotationDoesNotChangeFirstUseAuthorityOnAnUndeployedChain() public {
        uint256 fresh = vm.snapshotState();
        Signer[] memory initial = _list(_ecdsa(owner));
        Signer[] memory next = _list(_ecdsa(other));
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), initial));
        bytes[] memory proofs = _proofs(_raw(OTHER_KEY, _proofDigest(state, next, 0)));
        bytes[] memory rotation = new bytes[](1);
        rotation[0] = abi.encodeCall(Bootloader.setSigners, (next, proofs));
        bytes memory approval = _sig(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, rotation));
        assertEq(issuer.createAndMigrateWithSig(initial, 0, rotation, approval), proxy);
        assertEq(abi.encode(account.signers()), abi.encode(next));
        assertEq(account.updateNonce(), 1);

        assertTrue(vm.revertToState(fresh));
        vm.chainId(CHAIN_B);
        vm.deal(proxy, 5 ether);
        assertEq(issuer.getAddress(initial, 0), proxy);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(initial, 0, rotation, approval);
        bytes[] memory calls = _migration(implementation, _activate(initial[0]));
        bytes32 digest = _bootHash(proxy, address(this), initial, 0, calls);
        bytes memory wrong = _sig(OTHER_KEY, digest);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(initial, 0, calls, wrong);
        assertEq(proxy.code.length, 0);

        assertEq(issuer.createAndMigrateWithSig(initial, 0, calls, _sig(OWNER_KEY, digest)), proxy);
        assertEq(_target(), implementation);
        assertEq(abi.encode(account.signers()), abi.encode(initial));
        assertEq(account.updateNonce(), 1);
        assertEq(proxy.balance, 5 ether);
    }
}
