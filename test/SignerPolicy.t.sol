// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract SignerPolicyTest is AccountSetup {
    function _two(address a, address b) private view returns (Signer[] memory list) {
        list = new Signer[](2);
        list[0] = _ecdsa(a);
        list[1] = _ecdsa(b);
    }

    function _both(bytes32 hash) private pure returns (bytes memory) {
        return bytes.concat(_sig(OWNER_KEY, hash), _sig(OTHER_KEY, hash));
    }

    function testBootloaderRequiresExactFramingAndOrder() public {
        Signer[] memory list = _two(owner, other);
        proxy = issuer.create(list, 0);
        account = AccountModular(payable(proxy));
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(list)), _one(_aa())));
        bytes[] memory calls = _migration(implementation, init);
        bytes32 digest = _bootHash(proxy, address(this), list, 0, calls);
        bytes memory a = _sig(OWNER_KEY, digest);
        bytes memory b = _sig(OTHER_KEY, digest);
        bytes[] memory malformed = new bytes[](10);
        malformed[0] = "";
        malformed[1] = a;
        malformed[2] = b;
        malformed[3] = bytes.concat(b, a);
        malformed[4] = bytes.concat(a, a);
        malformed[5] = bytes.concat(a, b, hex"00");
        malformed[6] = bytes.concat(a, hex"00");
        malformed[7] = bytes.concat(a, hex"ffff", b);
        malformed[8] = bytes.concat(hex"4100", _raw(OWNER_KEY, digest), b);
        malformed[9] = bytes.concat(a, _sig(OTHER_KEY, keccak256("different digest")));
        for (uint256 i; i < malformed.length; ++i) {
            vm.expectRevert(Bootloader.InvalidSignature.selector);
            Bootloader(proxy).execute(OPDATA, _bootData(address(this), calls, malformed[i]));
            assertEq(account.updateNonce(), 0);
            assertEq(_target(), address(core));
        }
        Bootloader(proxy).execute(OPDATA, _bootData(address(this), calls, bytes.concat(a, b)));
        assertEq(account.updateNonce(), 1);
        bytes[] memory change = _updates(_keys(_ecdsa(other)), _code(nextImplementation, ""));
        digest = _updateHash(account, change, DEADLINE);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(change, DEADLINE, _sig(OTHER_KEY, digest)));
        assertEq(abi.encode(account.signers()), abi.encode(list));
        account.execute(OPDATA, _signedData(change, DEADLINE, _both(digest)));
        assertEq(account.updateNonce(), 3);
        assertEq(_target(), nextImplementation);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(other))));
    }

    function _change(Signer[] memory next, bytes[] memory proofs) private pure returns (bytes[] memory) {
        return _updates(abi.encodeCall(AccountUpdates.updateSigners, (next, proofs)));
    }

    function _badRotation(bytes[] memory change, bytes memory reason) private {
        bytes memory sig = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        vm.expectRevert(reason);
        account.execute(OPDATA, _signedData(change, DEADLINE, sig));
        assertEq(account.updateNonce(), 1);
        assertEq(account.authorityHash(), account.initialAuthority());
    }

    function testEachIncomingProofBindsListIndexAndCurrentAuthority() public {
        _direct();
        uint256 thirdKey = 0xbabe;
        address third = vm.addr(thirdKey);
        Signer[] memory next = _two(other, third);
        bytes32 state = account.authorityHash();
        bytes[] memory proofs = new bytes[](2);
        _badRotation(
            _change(next, new bytes[](1)), abi.encodeWithSelector(AccountAuth.InvalidProofCount.selector, 2, 1)
        );
        _badRotation(
            _change(next, new bytes[](3)), abi.encodeWithSelector(AccountAuth.InvalidProofCount.selector, 2, 3)
        );
        proofs[0] = _raw(OTHER_KEY, _proofDigest(state, next, 0));
        bytes memory bad = abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 1);
        _badRotation(_change(next, proofs), bad);
        proofs[1] = _raw(thirdKey, _proofDigest(state, next, 0));
        _badRotation(_change(next, proofs), bad);
        proofs[1] = _raw(thirdKey, _proofDigest(state, _two(owner, third), 1));
        _badRotation(_change(next, proofs), bad);
        proofs[1] = _raw(thirdKey, _proofDigest(bytes32(0), next, 1));
        _badRotation(_change(next, proofs), bad);
        proofs[1] = _raw(thirdKey, _proofDigest(state, next, 1));
        _badRotation(
            _change(_two(other, other), proofs),
            abi.encodeWithSelector(SignerLib.DuplicateSigner.selector, ecdsaVerifier, abi.encodePacked(other))
        );
        _badRotation(_change(_two(owner, third), proofs), abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
        _signed(_change(next, proofs), OWNER_KEY);
        assertEq(abi.encode(account.signers()), abi.encode(next));
        assertEq(account.updateNonce(), 2);
        Signer[] memory reversed = _two(third, other);
        bytes[] memory update =
            _updates(abi.encodeCall(AccountUpdates.updateSigners, (reversed, new bytes[](reversed.length))));
        bytes32 hash = _updateHash(account, update, DEADLINE);
        account.execute(
            OPDATA, _signedData(update, DEADLINE, bytes.concat(_sig(OTHER_KEY, hash), _sig(thirdKey, hash)))
        );
        assertEq(abi.encode(account.signers()), abi.encode(reversed));
        assertEq(account.updateNonce(), 3);
    }

    function testDeploymentOnlyDoesNotGrantAdaptersASecondInitialization() public {
        PackedUserOperation memory op = _firstOp();
        Signer[] memory list = _list(_ecdsa(owner));
        issuer.create(list, 0);
        vm.expectCall(address(adapter4337), abi.encodePacked(adapter4337.createAndMigrateWithSig.selector), 0);
        vm.expectPartialRevert(IEntryPoint.FailedOpWithRevert.selector);
        _handle(op);
        bytes memory init = _setup(_one(_frames()));
        bytes memory approval = _approval(address(adapterFrames), implementation, init);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        adapterFrames.createAndMigrateWithSig(list, 0, _migration(implementation, init), approval);
        assertEq(_target(), address(core));
        assertEq(account.updateNonce(), 0);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);

        init = _setup(_one(_aa()));
        Bootloader(proxy)
            .execute(
                OPDATA,
                _bootData(
                    address(this), _migration(implementation, init), _approval(address(this), implementation, init)
                )
            );
        _receipt(_ordinary(), true);
        assertEq(account.updateNonce(), 1);
    }
}
