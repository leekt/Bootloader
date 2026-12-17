// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Bytes} from "@openzeppelin/contracts/utils/Bytes.sol";
import {VmSafe} from "forge-std/Vm.sol";
import {SlotDerivation} from "@openzeppelin/contracts/utils/SlotDerivation.sol";
import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev Independent of the production layout and verifier types. The slot and struct
/// match kassandraoftroy/lean-account 0eac2ec, IPortableAccountCore.sol.
contract ReferenceReader {
    struct Credential {
        address verifier;
        bytes key;
    }

    struct Layout {
        Credential[] signers;
        uint256 updateNonce;
    }

    function read() external view returns (Credential[] memory, uint256) {
        Layout storage data;
        assembly ("memory-safe") {
            data.slot := 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00
        }
        return (data.signers, data.updateNonce);
    }
}

contract PortableLayoutTest is AccountSetup {
    function _checkLayout(Signer[] memory expected, uint256 nonce, address code) private {
        assertEq(_target(), code);
        assertEq(account.updateNonce(), nonce);
        assertEq(abi.encode(account.signers()), abi.encode(expected));
        assertEq(SIGNER_STORAGE, SlotDerivation.erc7201Slot("leanaccount.storage.LeanAccount"));
        assertEq(uint256(vm.load(proxy, SIGNER_STORAGE)), expected.length);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), nonce);
        assertEq(vm.load(proxy, SlotDerivation.erc7201Slot("bootloader.storage.KeyConfig")), 0);
        assertEq(vm.load(proxy, SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce")), 0);
        for (uint256 i; i < expected.length; ++i) {
            uint256 slot = uint256(keccak256(abi.encode(SIGNER_STORAGE))) + 2 * i;
            assertEq(vm.load(proxy, bytes32(slot)), bytes32(uint256(uint160(address(expected[i].verifier)))));
            bytes memory key = expected[i].key;
            bytes32 head = vm.load(proxy, bytes32(slot + 1));
            if (key.length == 20) {
                assertEq(head, bytes32(bytes20(key)) | bytes32(uint256(40)));
            } else {
                assertEq(key.length, 36);
                assertEq(uint256(head), 73);
                bytes32 data = keccak256(abi.encode(slot + 1));
                assertEq(vm.load(proxy, data), bytes32(key));
                assertEq(vm.load(proxy, bytes32(uint256(data) + 1)), bytes32(Bytes.slice(key, 32)));
            }
        }
        ReferenceReader reader = new ReferenceReader();
        vm.copyStorage(proxy, address(reader));
        (ReferenceReader.Credential[] memory actual, uint256 epoch) = reader.read();
        assertEq(abi.encode(actual), abi.encode(expected));
        assertEq(epoch, nonce);
    }

    function _repeat(Signer[] memory initial) private {
        vm.startStateDiffRecording();
        vm.prank(address(0xbeef));
        assertEq(issuer.create(initial, 0), proxy);
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        for (uint256 i; i < trace.length; ++i) {
            if (trace[i].account == proxy) {
                assertTrue(trace[i].kind == VmSafe.AccountAccessKind.Extcodesize);
            }
        }
    }

    function testRawHybridLayoutDeploymentRotationAndLaterMigration() public {
        PQ.Key memory pq = PQ.keygen(keccak256("portable layout"), 5);
        Signer[] memory initial = new Signer[](2);
        initial[0] = _ecdsa(owner);
        initial[1] = Signer(sphincsVerifier, abi.encodePacked(pq.pkSeed, pq.pkRoot));
        proxy = issuer.getAddress(initial, 0);
        account = AccountModular(payable(proxy));
        vm.prank(other);
        assertEq(issuer.create(initial, 0), proxy);
        _repeat(initial);
        _checkLayout(initial, 0, address(core));
        assertEq(AccountModular(payable(implementation)).checkSigners(initial), SIGNER_STORAGE);
        Signer[] memory next = new Signer[](2);
        next[0] = initial[1];
        next[1] = _ecdsa(other);
        bytes32 before = keccak256(abi.encode(address(core), uint256(0), initial));
        bytes[] memory proofs = new bytes[](2);
        proofs[1] = _raw(OTHER_KEY, _proofDigest(before, next, 1));
        bytes[] memory calls = new bytes[](1);
        calls[0] = abi.encodeCall(Bootloader.setSigners, (next, proofs));
        bytes32 hash = _bootHash(proxy, address(this), initial, 0, calls);
        Bootloader(proxy)
            .execute(
                OPDATA,
                _bootData(address(this), calls, bytes.concat(_sig(OWNER_KEY, hash), _pack(PQ.sign(pq, hash, 0))))
            );
        _repeat(initial);
        _checkLayout(next, 1, address(core));
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(next)), _one(_aa())));
        calls = _migration(implementation, init);
        hash = _bootHash(proxy, address(this), next, 1, calls);
        bytes memory signatures = bytes.concat(_pack(PQ.sign(pq, hash, 0)), _sig(OTHER_KEY, hash));
        Bootloader(proxy).execute(OPDATA, _bootData(address(this), calls, signatures));
        _repeat(initial);
        _checkLayout(next, 2, implementation);
        assertEq(account.signerHash(), keccak256(abi.encode(next)));
        assertEq(account.initialAuthority(), keccak256(abi.encode(implementation, uint256(2), next)));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithSig(initial, 0, calls, signatures);
    }

    function testDeploymentOnlyAndSignedFirstUseHaveOneAddress() public {
        Signer[] memory list = new Signer[](2);
        list[0] = _ecdsa(owner);
        list[1] = _ecdsa(other);
        address predicted = issuer.getAddress(list, 0);
        uint256 snap = vm.snapshotState();
        vm.prank(address(123));
        assertEq(issuer.create(list, 0), predicted);
        assertEq(Bootloader(predicted).updateNonce(), 0);
        assertEq(abi.encode(Bootloader(predicted).signers()), abi.encode(list));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithSig(list, 0, new bytes[](0), "");
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        issuer.createAndMigrateWithClaim(list, 0, new bytes[](0));
        assertTrue(vm.revertToState(snap));
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(list)), _one(_aa())));
        bytes[] memory calls = _migration(implementation, init);
        bytes32 digest = _bootHash(predicted, address(this), list, 0, calls);
        bytes memory signed = bytes.concat(_sig(OWNER_KEY, digest), _sig(OTHER_KEY, digest));
        assertEq(issuer.createAndMigrateWithSig(list, 0, calls, signed), predicted);
        assertEq(AccountModular(payable(predicted)).updateNonce(), 1);
        (list[0], list[1]) = (list[1], list[0]);
        assertNotEq(issuer.getAddress(list, 0), predicted);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(list, 0, calls, signed);
    }

    function testLegacySingletonAndNonceSlotsAreNeverImportedOrOverwritten() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        assertEq(issuer.create(initial, 0), proxy);
        bytes32 oldKey = SlotDerivation.erc7201Slot("bootloader.storage.KeyConfig");
        bytes32 oldData = bytes32(uint256(oldKey) + 1);
        bytes32 oldNonce = SlotDerivation.erc7201Slot("bootloader.storage.UpdateNonce");
        bytes32 verifier = bytes32(uint256(uint160(address(ecdsaVerifier))));
        bytes32 key = bytes32(bytes20(other)) | bytes32(uint256(40));
        vm.store(proxy, oldKey, verifier);
        vm.store(proxy, oldData, key);
        vm.store(proxy, oldNonce, bytes32(uint256(42)));
        assertEq(abi.encode(account.signers()), abi.encode(initial));
        assertEq(account.updateNonce(), 0);

        bytes memory setup = _setup(_one(_aa()));
        Bootloader(proxy)
            .execute(
                OPDATA,
                _bootData(
                    address(this), _migration(implementation, setup), _approval(address(this), implementation, setup)
                )
            );
        assertEq(account.authorityHash(), keccak256(abi.encode(implementation, uint256(1), initial)));
        assertEq(vm.load(proxy, oldKey), verifier);
        assertEq(vm.load(proxy, oldData), key);
        assertEq(uint256(vm.load(proxy, oldNonce)), 42);
    }

    function testIdenticalValidationForPredictionDeploymentAndPreflight() public {
        _reject(new Signer[](0), abi.encodeWithSelector(SignerLib.NoSigners.selector));
        Signer[] memory duplicate = new Signer[](2);
        duplicate[0] = _ecdsa(owner);
        duplicate[1] = _ecdsa(owner);
        _reject(
            duplicate,
            abi.encodeWithSelector(SignerLib.DuplicateSigner.selector, ecdsaVerifier, abi.encodePacked(owner))
        );
        duplicate[1].verifier = sphincsVerifier;
        // The core checks distinct verifier/key pairs without interpreting key bytes.
        assertEq(issuer.create(duplicate, 0), issuer.getAddress(duplicate, 0));
        duplicate[1].key = "";
        _reject(duplicate, abi.encodeWithSelector(SignerLib.EmptyKey.selector));
        duplicate[1] = _ecdsa(other);
        vm.etch(address(ecdsaVerifier), "");
        _reject(duplicate, abi.encodeWithSelector(SignerLib.NotAVerifier.selector, ecdsaVerifier));
    }

    function testCompatibilityQueryRunsOnlyOnImplementations() public {
        Signer[] memory list = _list(_ecdsa(owner));
        assertEq(core.checkSigners(list), SIGNER_STORAGE);
        assertEq(AccountModular(payable(implementation)).checkSigners(list), SIGNER_STORAGE);
        uint256 fresh = vm.snapshotState();
        issuer.create(list, 0);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        Bootloader(proxy).checkSigners(list);
        assertTrue(vm.revertToState(fresh));
        _direct();
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        account.checkSigners(list);
        assertEq(account.updateNonce(), 1);
    }

    function _reject(Signer[] memory list, bytes memory reason) private {
        vm.expectRevert(reason);
        issuer.getAddress(list, 0);
        vm.expectRevert(reason);
        issuer.create(list, 0);
        vm.expectRevert(reason);
        issuer.createAndMigrateWithSig(list, 0, new bytes[](0), "");
        vm.expectRevert(reason);
        issuer.createAndMigrateWithClaim(list, 0, new bytes[](0));
        vm.expectRevert(reason);
        AccountModular(payable(implementation)).checkSigners(list);
    }
}
