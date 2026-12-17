// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract AllOfRootTest is AccountSetup {
    uint256 internal constant CHAIN_B = 8453;

    IERC7913SignatureVerifier private allOf;
    LeanSphincsSigner.Key private pq;
    Signer private initial;
    address private sender;

    function setUp() public override {
        _base();
        allOf = IERC7913SignatureVerifier(_deploy("Verifiers.sol:AllOfVerifier", ""));
        pq = LeanSphincsSigner.keygen(keccak256("pair root"), 5);
        address[] memory verifiers = new address[](2);
        (verifiers[0], verifiers[1]) = (address(sphincsVerifier), address(ecdsaVerifier));
        bytes[] memory keys = new bytes[](2);
        (keys[0], keys[1]) = (abi.encodePacked(pq.pkSeed, pq.pkRoot), abi.encodePacked(owner));
        initial = Signer(allOf, abi.encode(verifiers, keys));
        sender = issuer.getAddress(_list(initial), 0);
    }

    function _only(bytes memory data) private pure returns (bytes[] memory calls) {
        calls = new bytes[](1);
        calls[0] = data;
    }

    function _both(bytes memory first, bytes memory second) private pure returns (bytes memory) {
        bytes[] memory sigs = new bytes[](2);
        (sigs[0], sigs[1]) = (first, second);
        return _pack(abi.encode(sigs));
    }

    function _digest(bytes[] memory calls) private view returns (bytes32) {
        return _bootHash(sender, address(this), initial, 0, calls);
    }

    function _accept(Signer memory next, uint256 nextKey) private view returns (bytes memory) {
        bytes32 state = keccak256(abi.encode(address(core), uint256(0), _list(initial)));
        bytes32 digest = _typed(
            sender,
            keccak256(
                abi.encode(
                    keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)"),
                    state,
                    keccak256(abi.encode(_list(next))),
                    uint256(0)
                )
            )
        );
        return _raw(nextKey, digest);
    }

    function testBrokenEcdsaHalfCannotTakeUndeployedChain() public {
        vm.chainId(CHAIN_B);
        bytes[] memory grab = _migration(implementation, _activate(initial));
        bytes32 digest = _digest(grab);
        bytes memory ecdsaOnly = _raw(OWNER_KEY, digest);

        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, grab, _both(new bytes(5646), ecdsaOnly));

        bytes[] memory one = new bytes[](1);
        one[0] = ecdsaOnly;
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, grab, _pack(abi.encode(one)));
        assertEq(sender.code.length, 0);

        issuer.createAndMigrateWithSig(_list(initial), 0, grab, _both(LeanSphincsSigner.sign(pq, digest, 0), ecdsaOnly));
        assertGt(sender.code.length, 0);
    }

    function testPairOpensEachChainAndHandsDailyUseToAHotKey() public {
        Signer memory hot = _ecdsa(other);
        for (uint256 chain = 1; chain <= 2; ++chain) {
            uint256 fresh = vm.snapshotState();
            vm.chainId(chain == 1 ? 1 : CHAIN_B);
            assertEq(issuer.getAddress(_list(initial), 0), sender);
            bytes[] memory rotation =
                _only(abi.encodeCall(Bootloader.setSigners, (_list(hot), _proofs(_accept(hot, OTHER_KEY)))));
            bytes32 digest = _digest(rotation);
            issuer.createAndMigrateWithSig(
                _list(initial), 0, rotation, _both(LeanSphincsSigner.sign(pq, digest, 0), _raw(OWNER_KEY, digest))
            );
            assertEq(abi.encode(Bootloader(sender).signers()), abi.encode(_list(hot)));
            assertEq(Bootloader(sender).updateNonce(), 1);
            assertTrue(vm.revertToState(fresh));
        }
    }
}
