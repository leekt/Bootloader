// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {PortableUpdate, PortableUpdates} from "../src/auth/PortableUpdates.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract PortableHistoryTest is AccountSetup {
    uint256 internal constant HOME = 1;
    uint256 internal constant FRESH = 8453;
    uint256 internal constant THIEF_KEY = 0xbad;
    address internal constant RELAYER = address(0x5e1a7);

    struct Signed {
        PortableUpdate update;
        bytes signatures;
        bytes[] keyProofs;
    }

    function setUp() public override {
        _base();
        _setup7710();
        vm.chainId(HOME);
    }

    function _state(address code, uint256 nonce, Signer[] memory active) internal pure returns (bytes32) {
        return keccak256(abi.encode(code, nonce, active));
    }

    function _digest(PortableUpdate memory update) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                proxy
            )
        );
        bytes32 message = keccak256(
            abi.encode(
                keccak256(
                    "PortableUpdate(uint256 chainId,bytes32 replaces,bytes32 nextSigners,address implementation,bytes initData)"
                ),
                update.chainId,
                update.replaces,
                update.next.length == 0 ? bytes32(0) : keccak256(abi.encode(update.next)),
                update.implementation,
                keccak256(update.initData)
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function _migrateStep(bytes32 state, uint256 key, address code, bytes memory initData)
        internal
        view
        returns (Signed memory signed)
    {
        signed.update = PortableUpdate(0, state, new Signer[](0), code, initData);
        signed.signatures = _sig(key, _digest(signed.update));
    }

    function _rotate(bytes32 state, uint256 key, uint256 nextKey) internal view returns (Signed memory signed) {
        signed.update = PortableUpdate(0, state, _list(_ecdsa(vm.addr(nextKey))), address(0), "");
        bytes32 digest = _digest(signed.update);
        signed.signatures = _sig(key, digest);
        signed.keyProofs = _proofs(_raw(nextKey, digest));
    }

    function _history() internal view returns (Signed[3] memory steps) {
        Signer[] memory initial = _list(_ecdsa(owner));
        Signer[] memory rotated = _list(_ecdsa(other));
        steps[0] = _migrateStep(_state(address(core), 0, initial), OWNER_KEY, implementation, _activate(_ecdsa(owner)));
        steps[1] = _rotate(_state(implementation, 1, initial), OWNER_KEY, OTHER_KEY);
        steps[2] = _migrateStep(_state(implementation, 2, rotated), OTHER_KEY, nextImplementation, "");
    }

    function _apply(Signed memory step) internal {
        vm.prank(RELAYER);
        PortableUpdates(proxy).applyPortableUpdate(step.update, step.signatures, step.keyProofs);
    }

    function _assertReached(Signer[] memory expected, address code, uint256 nonce) internal view {
        assertEq(abi.encode(account.signers()), abi.encode(expected));
        assertEq(_target(), code);
        assertEq(account.portableNonce(), nonce);
    }

    function testFreshChainReplaysWholeHistoryWithoutTheInitialKey() public {
        Signed[3] memory steps = _history();
        uint256 fresh = vm.snapshotState();

        issuer.create(_list(_ecdsa(owner)), 0);
        _apply(steps[0]);
        _manage(_install(TransportConfigs.erc1271(_deploy("Transport1271.sol:Transport1271", ""))));
        _apply(steps[1]);
        _apply(steps[2]);
        _assertReached(_list(_ecdsa(other)), nextImplementation, 3);
        assertEq(account.updateNonce(), 4);

        assertTrue(vm.revertToState(fresh));
        vm.chainId(FRESH);
        assertEq(issuer.create(_list(_ecdsa(owner)), 0), proxy);
        for (uint256 i; i < steps.length; ++i) {
            _apply(steps[i]);
        }
        _assertReached(_list(_ecdsa(other)), nextImplementation, 3);
        assertEq(account.updateNonce(), 3);
        assertEq(proxy.balance, 5 ether);
    }

    function testLocalInstallCannotJoinMidHistory() public {
        Signed[3] memory steps = _history();
        vm.chainId(FRESH);
        _direct();
        assertEq(account.portableNonce(), 0);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[1]);
    }

    function testReplayedOrReorderedStepsRevert() public {
        Signed[3] memory steps = _history();
        vm.chainId(FRESH);
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[1]);
        _apply(steps[0]);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[2]);
        _apply(steps[1]);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[1]);
        _assertReached(_list(_ecdsa(other)), implementation, 2);
    }

    function testRotatingBackDoesNotReopenAnOldStep() public {
        Signed[3] memory steps = _history();
        vm.chainId(FRESH);
        issuer.create(_list(_ecdsa(owner)), 0);
        _apply(steps[0]);
        _apply(steps[1]);
        _apply(_rotate(_state(implementation, 2, _list(_ecdsa(other))), OTHER_KEY, OWNER_KEY));
        _assertReached(_list(_ecdsa(owner)), implementation, 3);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[1]);
    }

    function testChainScopedUpdateOnlyAppliesOnItsChain() public {
        bytes32 genesis = _state(address(core), 0, _list(_ecdsa(owner)));
        PortableUpdate memory update =
            PortableUpdate(HOME, genesis, new Signer[](0), implementation, _activate(_ecdsa(owner)));
        bytes memory signatures = _sig(OWNER_KEY, _digest(update));
        vm.chainId(FRESH);
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.expectRevert(PortableUpdates.WrongChain.selector);
        PortableUpdates(proxy).applyPortableUpdate(update, signatures, new bytes[](0));
        vm.chainId(HOME);
        PortableUpdates(proxy).applyPortableUpdate(update, signatures, new bytes[](0));
        assertEq(_target(), implementation);
    }

    function testAppCallInInitDataIsNotPortable() public {
        bytes memory payment = abi.encodeCall(IERC7821.execute, (BASIC, ""));
        Signed memory step =
            _migrateStep(_state(address(core), 0, _list(_ecdsa(owner))), OWNER_KEY, implementation, payment);
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.expectRevert(PortableUpdates.NotPortableSetup.selector);
        _apply(step);
    }

    function testNewKeyMustProvePossession() public {
        Signed[3] memory steps = _history();
        issuer.create(_list(_ecdsa(owner)), 0);
        _apply(steps[0]);
        Signed memory rotation = steps[1];
        rotation.keyProofs = _proofs("");
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
        _apply(rotation);
        rotation.keyProofs = _proofs(_raw(THIEF_KEY, _digest(rotation.update)));
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 0));
        _apply(rotation);
    }

    function testChainBoundSignatureIsNotPortable() public {
        Signed memory step = _history()[0];
        bytes32 portable = _digest(step.update);
        step.signatures = _sig(OWNER_KEY, _typed(proxy, portable));
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.expectRevert(PortableUpdates.InvalidPortableSignature.selector);
        _apply(step);
    }

    function testLocalRotationStopsThePortableChain() public {
        Signed[3] memory steps = _history();
        vm.chainId(FRESH);
        issuer.create(_list(_ecdsa(owner)), 0);
        _apply(steps[0]);
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[1]);
    }

    function testSingletonRejectsDirectUse() public {
        Signed memory step = _history()[0];
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        core.applyPortableUpdate(step.update, step.signatures, step.keyProofs);
    }

    function testLeakedInitialKeyStillWinsAnUntouchedChain() public {
        Signed[3] memory steps = _history();
        Signed memory theft = _rotate(_state(implementation, 1, _list(_ecdsa(owner))), OWNER_KEY, THIEF_KEY);
        vm.chainId(FRESH);
        issuer.create(_list(_ecdsa(owner)), 0);
        _apply(steps[0]);
        _apply(theft);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(steps[1]);
        _assertReached(_list(_ecdsa(vm.addr(THIEF_KEY))), implementation, 2);
    }

    function testSignedRootMustBeTheCurrentState() public {
        Signed[3] memory steps = _history();
        Signed memory skip = _rotate(_state(implementation, 1, _list(_ecdsa(owner))), OWNER_KEY, OTHER_KEY);
        vm.chainId(FRESH);
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(skip);
        _apply(steps[0]);
        Signed memory forged = steps[1];
        forged.update.replaces = _state(implementation, 1, _list(_ecdsa(other)));
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        _apply(forged);
        _apply(skip);
        _assertReached(_list(_ecdsa(other)), implementation, 2);
    }

    function testSignatureCoversTheReplacedRoot() public {
        Signed memory step = _history()[0];
        step.signatures = _sig(
            OWNER_KEY,
            _digest(
                PortableUpdate(
                    0, bytes32(uint256(1)), step.update.next, step.update.implementation, step.update.initData
                )
            )
        );
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.expectRevert(PortableUpdates.InvalidPortableSignature.selector);
        _apply(step);
    }
}
