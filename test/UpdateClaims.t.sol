// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {FrameConstants} from "../src/examples/ExampleConstants.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {FrameClaims} from "../src/examples/transports/frames/FrameClaims.sol";
import {IFrameVerifier} from "../src/examples/transports/frames/IFrameVerifier.sol";
import {FrameSetup, StaticInstructions} from "./helpers/FrameSetup.sol";
import {StandardOnly} from "./helpers/StandardOnly.sol";

/// @dev Model only HASCLAIM. No other instruction is available to authorize these updates.
contract ModeledUpdateClaimsTest is FrameSetup {
    Bootloader private boot;
    Signer[] private initial;

    function setUp() public override {
        _base();
        _setupFrames();
        boot = Bootloader(proxy);
        initial.push(_ecdsa(owner));
        model.begin(address(this), keccak256("relay transaction"));
        address instructions = address(new StaticInstructions(model, 0, address(claims)));
        vm.mockFunction(claims.frameHelper(), instructions, abi.encodePacked(FrameConstants.HASCLAIM, bytes3(0)));
    }

    function _claim(uint256 key, bytes32 digest) private {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest == 0 ? model.sigHash() : digest);
        model.proofFrame(SECP, bytes32(uint256(uint160(vm.addr(key)))), digest, abi.encodePacked(v - 27, r, s));
    }

    function _missing(address who) private pure returns (bytes memory) {
        return abi.encodeWithSelector(FrameClaims.MissingClaim.selector, SECP, bytes32(uint256(uint160(who))));
    }

    function _create(bytes[] memory changes) private {
        issuer.createAndMigrateWithClaim(initial, 0, changes);
    }

    function testSignatureAndExplicitClaimUseTheSameInstallationDigest() public {
        bytes memory setup = _activate(_ecdsa(owner));
        bytes[] memory changes = _migration(implementation, setup);
        bytes32 digest = _bootHash(proxy, address(this), initial, 0, changes);
        uint256 snapshot = vm.snapshotState();
        issuer.createAndMigrateWithSig(initial, 0, changes, _sig(OWNER_KEY, digest));
        bytes32 installed = account.authorityHash();
        assertTrue(vm.revertToState(snapshot));

        _claim(OTHER_KEY, 0);
        _claim(OWNER_KEY, 0);
        vm.expectRevert(_missing(owner));
        _create(changes);
        assertEq(proxy.code.length, 0);
        _claim(OWNER_KEY, digest);
        // Even a valid claim cannot be selected through the signature entry point.
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(initial, 0, changes, hex"01");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(initial, 0, changes, hex"0100");
        vm.expectRevert(_missing(owner));
        _create(_migration(nextImplementation, setup));
        vm.expectRevert(_missing(owner));
        _create(_migration(implementation, bytes.concat(setup, hex"00")));
        vm.prank(other);
        vm.expectRevert(_missing(owner));
        _create(changes);
        vm.expectRevert(_missing(owner));
        issuer.createAndMigrateWithClaim(initial, 1, changes);
        assertEq(proxy.code.length, 0);
        _create(changes);
        assertEq(account.authorityHash(), installed);
        assertEq(account.updateNonce(), 1);
        assertFalse(model.senderApproved());
        assertEq(model.payer(), address(0));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        _create(changes);
    }

    function testClaimAdapterRequiresItsCallerAndItsOwnRoute() public {
        bytes[] memory changes = _migration(implementation, _activate(_ecdsa(owner)));
        _claim(OWNER_KEY, _bootHash(proxy, address(adapterFrames), initial, 0, changes));
        vm.expectRevert(_missing(owner));
        _create(changes);
        vm.expectRevert(FactoryAdapter.Unauthorized.selector);
        adapterFrames.createAndMigrateWithClaim(initial, 0, changes);
        vm.prank(FRAME_CALLER);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        adapterFrames.createAndMigrateWithSig(initial, 0, changes, hex"01");
        assertEq(proxy.code.length, 0);
        vm.prank(FRAME_CALLER);
        assertEq(adapterFrames.createAndMigrateWithClaim(initial, 0, changes), proxy);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
    }

    function _rotation(uint256 proofKey) private view returns (bytes memory) {
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), initial));
        Signer memory next = _ecdsa(other);
        bytes memory proof = _raw(proofKey, _proofDigest(state, next));
        return abi.encodeCall(Bootloader.setSigners, (_list(next), _proofs(proof)));
    }

    function testClaimRotationStillRequiresPossessionThenOnlyBMayMigrate() public {
        issuer.create(initial, 0);
        bytes[] memory rotate = _updates(_rotation(OWNER_KEY));
        _claim(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, rotate));
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
        boot.execute(OPDATA, _bootData(address(this), rotate, hex"01"));
        assertEq(boot.updateNonce(), 0);
        rotate = _updates(_rotation(OTHER_KEY));
        _claim(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, rotate));
        boot.execute(OPDATA, _bootData(address(this), rotate, hex"01"));
        assertEq(boot.updateNonce(), 1);
        assertEq(_target(), address(core));
        assertEq(abi.encode(boot.signers()), abi.encode(_list(_ecdsa(other))));

        bytes[] memory migrate = _migration(implementation, _activate(_ecdsa(other)));
        bytes32 digest = _bootHash(proxy, address(this), _ecdsa(other), 1, migrate);
        _claim(OWNER_KEY, digest);
        _claim(OTHER_KEY, _bootHash(proxy, address(this), _ecdsa(other), 0, migrate));
        vm.expectRevert(_missing(other));
        boot.execute(OPDATA, _bootData(address(this), migrate, hex"01"));
        _claim(OTHER_KEY, digest);
        boot.execute(OPDATA, _bootData(address(this), migrate, hex"01"));
        assertEq(account.updateNonce(), 2);
        assertEq(_target(), implementation);
    }

    function testClaimBindsBothUpdatesAndPreflightSeesReplacement() public {
        bytes[] memory install = _migration(implementation, _activate(_ecdsa(other)));
        bytes[] memory both = _updates(_rotation(OTHER_KEY), install[0]);
        _claim(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, both));
        vm.expectRevert(_missing(owner));
        _create(install);
        vm.expectRevert(_missing(owner));
        _create(_updates(both[0]));
        bytes memory check = abi.encodeCall(AccountAuth.checkSigners, _list(_ecdsa(other)));
        vm.mockCallRevert(implementation, check, hex"1234");
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        _create(both);
        assertEq(proxy.code.length, 0);
        vm.clearMockedCalls();
        vm.expectCall(implementation, check, 1);
        _create(both);
        assertEq(account.updateNonce(), 2);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
    }

    function _setupFor(Signer[] memory list) private pure returns (bytes memory) {
        return abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(list)), new AccountModular.Transport[](0)));
    }

    function testHybridRequiresEveryClaimOverTheExplicitDigest() public {
        PQ.Key memory pq = PQ.keygen(keccak256("update"), 5);
        bytes memory key = abi.encodePacked(pq.pkSeed, pq.pkRoot);
        initial.push(Signer(sphincsVerifier, key));
        address predicted = issuer.getAddress(initial, 0);
        bytes[] memory changes = _migration(implementation, _setupFor(initial));
        bytes32 digest = _bootHash(predicted, address(this), initial, 0, changes);
        _claim(OWNER_KEY, digest);
        address proof = claims.sphincsProof();
        vm.expectRevert(abi.encodeWithSelector(FrameClaims.MissingClaim.selector, proof, keccak256(key)));
        _create(changes);
        model.proofFrame(proof, keccak256(key), digest, bytes.concat(key, PQ.sign(pq, digest, 0)));
        _create(changes);
        assertEq(abi.encode(Bootloader(predicted).signers()), abi.encode(initial));
    }

    function testUnresolvedOrDuplicateClaimsFail() public {
        StandardOnly plain = new StandardOnly();
        initial.push(Signer(plain, abi.encodePacked(owner)));
        address predicted = issuer.getAddress(initial, 0);
        bytes[] memory changes = _migration(implementation, _setupFor(initial));
        _claim(OWNER_KEY, _bootHash(predicted, address(this), initial, 0, changes));
        vm.expectRevert(FrameClaims.NoFrameVerifier.selector);
        _create(changes);
        vm.mockCall(
            address(plain),
            abi.encodeWithSelector(IFrameVerifier.frameClaim.selector),
            abi.encode(SECP, bytes32(uint256(uint160(owner))))
        );
        vm.expectRevert(FrameClaims.InvalidFrame.selector);
        _create(changes);
        assertEq(predicted.code.length, 0);
    }

    function testCheckerAndHelperArePinnedAndOptionalForSignatures() public {
        bytes[] memory changes = _migration(implementation, _activate(_ecdsa(owner)));
        vm.etch(claims.frameHelper(), hex"00");
        vm.expectRevert(FrameClaims.InvalidFrame.selector);
        _create(changes);
        vm.etch(address(claims), hex"00");
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        _create(changes);
        bytes32 digest = _bootHash(proxy, address(this), initial, 0, changes);
        issuer.createAndMigrateWithSig(initial, 0, changes, _sig(OWNER_KEY, digest));
        assertEq(_target(), implementation);
    }
}
