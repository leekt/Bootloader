// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract PqRootTest is AccountSetup {
    uint256 internal constant CHAIN_B = 8453;

    LeanSphincsSigner.Key private root;
    Signer private initial;
    address private sender;

    function setUp() public override {
        _base();
        root = LeanSphincsSigner.keygen(keccak256("pq root"), 5);
        initial = Signer(sphincsVerifier, abi.encodePacked(root.pkSeed, root.pkRoot));
        sender = issuer.getAddress(_list(initial), 0);
    }

    function _only(bytes memory data) private pure returns (bytes[] memory calls) {
        calls = new bytes[](1);
        calls[0] = data;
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

    function _byRoot(bytes[] memory calls) private view returns (bytes memory) {
        return _pack(LeanSphincsSigner.sign(root, _bootHash(sender, address(this), initial, 0, calls), 0));
    }

    function testLeakedHotKeyCannotTakeUndeployedChainWhenRootIsPq() public {
        uint256 fresh = vm.snapshotState();
        Signer memory hot = _ecdsa(other);
        bytes[] memory rotation =
            _only(abi.encodeCall(Bootloader.setSigners, (_list(hot), _proofs(_accept(hot, OTHER_KEY)))));
        issuer.createAndMigrateWithSig(_list(initial), 0, rotation, _byRoot(rotation));
        assertEq(abi.encode(Bootloader(sender).signers()), abi.encode(_list(hot)));
        assertEq(Bootloader(sender).updateNonce(), 1);

        assertTrue(vm.revertToState(fresh));
        vm.chainId(CHAIN_B);
        bytes[] memory grab = _migration(implementation, _activate(initial));
        bytes memory byHot = _sig(OTHER_KEY, _bootHash(sender, address(this), initial, 0, grab));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        issuer.createAndMigrateWithSig(_list(initial), 0, grab, byHot);
        assertEq(sender.code.length, 0);

        issuer.createAndMigrateWithSig(_list(initial), 0, grab, _byRoot(grab));
        assertGt(sender.code.length, 0);
    }

    function testPqRootStillOpensEachNewChainItself() public {
        vm.chainId(CHAIN_B);
        Signer memory hot = _ecdsa(other);
        bytes[] memory rotation =
            _only(abi.encodeCall(Bootloader.setSigners, (_list(hot), _proofs(_accept(hot, OTHER_KEY)))));
        issuer.createAndMigrateWithSig(_list(initial), 0, rotation, _byRoot(rotation));
        assertEq(abi.encode(Bootloader(sender).signers()), abi.encode(_list(hot)));
        assertEq(Bootloader(sender).updateNonce(), 1);
    }
}
