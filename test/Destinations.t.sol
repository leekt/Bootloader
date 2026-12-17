// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {SimpleBunkerModeAccount} from "bunker/SimpleBunkerModeAccount.sol";
import {BunkerAccount} from "leekt/BunkerAccount.sol";
import {Signer} from "../src/auth/Signer.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {ACTIVATION_SLOT} from "../src/examples/ExampleConstants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {IAccountSigner} from "../src/examples/IAccountSigner.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev An initializer with the signer-list selector must see the live list, including any rotation.
contract ListDestination is AccountAuth {
    bytes32 private immutable expectedHash;
    error InvalidList();

    constructor(Signer[] memory accepted) {
        expectedHash = keccak256(abi.encode(accepted));
    }

    function checkSigners(Signer[] calldata proposed) external view override returns (bytes32) {
        require(address(this) == SELF && keccak256(abi.encode(proposed)) == expectedHash, InvalidList());
        return SIGNER_STORAGE;
    }

    function initialize(Signer[] calldata expected) external {
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF);
        Signer[] storage current;
        assembly ("memory-safe") { current.slot := SIGNER_STORAGE }
        require(keccak256(abi.encode(current)) == keccak256(abi.encode(expected)), InvalidList());
    }
}

contract WritingDestination {
    bool public written;

    function checkSigners(Signer[] calldata) external returns (bytes32) {
        written = true;
        return SIGNER_STORAGE;
    }

    function initialize() external {}
}

/// @dev Accepts the shared layout directly without ERC-165, ERC-1822 or wallet-specific getters.
contract IndependentDestination is AccountAuth {
    address public owner;
    error InvalidSetup();

    function initialize(address key) external {
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF, InvalidSetup());
        owner = key;
        require(key != address(0), InvalidSetup());
    }

    function alterState(bool nonce) external {
        if (nonce) ++_layout().updateNonce;
        else _layout().signers[0].key = hex"01";
    }

    function redirect(address other) external {
        ERC1967Utils.upgradeToAndCall(other, "");
    }
}

/// @dev A compatible namespace alone cannot guarantee that a wallet reports its inherited policy.
contract ReadableDestination is AccountAuth, IAccountSigner, IERC165 {
    bytes private encoded;
    bytes32 public signerHash;

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IAccountSigner).interfaceId;
    }

    function initialize(Signer[] calldata key, bytes32 reported) external {
        require(msg.sender == address(this) && encoded.length == 0);
        encoded = abi.encode(key);
        signerHash = reported;
    }

    function signers() external view returns (Signer[] memory) {
        return abi.decode(encoded, (Signer[]));
    }
}

contract DestinationsTest is AccountSetup {
    uint256 constant BACKUP_KEY = 0xCAFE;

    function _first(address target, bytes memory setup) private {
        bytes memory approval = _approval(address(this), target, setup);
        assertEq(issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, _migration(target, setup), approval), proxy);
        assertEq(_target(), target);
    }

    function _switch(address target, bytes memory setup) private {
        _direct(_aa());
        _receipt(_update(_single(1, _code(target, setup)), "", OWNER_KEY), true);
        assertEq(_target(), target);
    }

    function testCompatibleDestinationNeedsNoOtherInterfaces() public {
        address target = address(new IndependentDestination());
        bytes memory setup = abi.encodeCall(IndependentDestination.initialize, other);
        uint256 snapshot = vm.snapshotState();
        _first(target, setup);
        assertEq(vm.load(proxy, ACTIVATION_SLOT), bytes32(0));
        // Bootloader consumes its signed migration even for a destination that ignores the nonce.
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 1);
        assertEq(IndependentDestination(proxy).owner(), other);
        assertTrue(vm.revertToState(snapshot));
        _switch(target, setup);
        assertEq(IndependentDestination(proxy).owner(), other);
    }

    function testSignedUpgradeStillChecksAdvertisedGetters() public {
        _direct(_aa());
        bytes32 expected = account.signerHash();
        address target = address(new ReadableDestination());
        for (uint256 i; i < 2; ++i) {
            bytes memory bad = abi.encodeCall(
                ReadableDestination.initialize, (_list(_ecdsa(i == 0 ? other : owner)), i == 0 ? expected : bytes32(0))
            );
            bytes[] memory update = _updates(_code(target, bad));
            bytes memory sig = _sig(OWNER_KEY, _updateHash(account, update, DEADLINE));
            vm.expectRevert(AccountAuth.InvalidImplementation.selector);
            account.execute(OPDATA, _signedData(update, DEADLINE, sig));
            assertEq(_target(), implementation);
            assertEq(account.updateNonce(), 1);
            assertEq(account.signerHash(), expected);
        }
        bytes memory setup = abi.encodeCall(ReadableDestination.initialize, (_list(_ecdsa(owner)), expected));
        _signed(_updates(_code(target, setup)), OWNER_KEY);
        assertEq(_target(), target);
        assertEq(IAccountSigner(proxy).signerHash(), expected);
        assertEq(IAccountSigner(proxy).signers()[0].key, abi.encodePacked(owner));
    }

    function testRejectEmptyExternalUpgradeAndRedirectOnBothPaths() public {
        address target = address(new IndependentDestination());
        bytes memory init = abi.encodeCall(IndependentDestination.redirect, nextImplementation);
        bytes memory approval = _approval(address(this), target, init);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, _migration(target, init), approval);
        assertEq(proxy.code.length, 0);
        _direct(_aa());
        for (uint256 i; i < 2; ++i) {
            bytes[] memory change = _updates(_code(target, i == 0 ? bytes("") : init));
            bytes memory signature = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
            vm.expectRevert(AccountAuth.InvalidImplementation.selector);
            account.execute(OPDATA, _signedData(change, DEADLINE, signature));
            assertEq(_target(), implementation);
            assertEq(account.updateNonce(), 1);
        }
    }

    function testForeignSetupRevertUnwindsDeploymentAndRuntimeUpgrade() public {
        address target = address(new IndependentDestination());
        bytes memory init = abi.encodeCall(IndependentDestination.initialize, address(0));
        bytes memory approval = _approval(address(this), target, init);
        vm.expectRevert(IndependentDestination.InvalidSetup.selector);
        issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, _migration(target, init), approval);
        assertEq(proxy.code.length, 0);
        _direct(_aa());
        assertTrue(account.supportsInterface(type(IAccountSigner).interfaceId));
        assertEq(type(IAccountSigner).interfaceId, bytes4(0x585b99f7));
        assertFalse(account.supportsInterface(0xffffffff));
        bytes32 before = account.authorityHash();
        PackedUserOperation memory op = _update(_single(1, _code(target, init)), _mark(), OWNER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(IndependentDestination.InvalidSetup.selector)
            )
        );
        _handle(op);
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), before);
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testListInitializerCannotImplicitlyClearSigners() public {
        address target = address(new ListDestination(_list(_ecdsa(owner))));
        bytes memory init = abi.encodeCall(ListDestination.initialize, _list(_ecdsa(owner)));
        uint256 snapshot = vm.snapshotState();
        _first(target, init);
        assertEq(uint256(vm.load(proxy, SIGNER_STORAGE)), 1);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 1);
        assertTrue(vm.revertToState(snapshot));

        _direct(_aa());
        bytes memory rotation = _proven(other, OTHER_KEY);
        bytes[] memory change = _updates(rotation, _code(target, init));
        bytes memory signature = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        // The old policy is acceptable to this destination, the proposed policy is not.
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        account.execute(OPDATA, _signedData(change, DEADLINE, signature));
        assertEq(account.authorityHash(), account.initialAuthority());
        target = address(new ListDestination(_list(_ecdsa(other))));
        change = _updates(rotation, _code(target, init));
        signature = _sig(OWNER_KEY, _updateHash(account, change, DEADLINE));
        vm.expectRevert(ListDestination.InvalidList.selector);
        account.execute(OPDATA, _signedData(change, DEADLINE, signature));
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(owner))));

        init = abi.encodeCall(ListDestination.initialize, _list(_ecdsa(other)));
        _signed(_updates(rotation, _code(target, init)), OWNER_KEY);
        assertEq(_target(), target);
        assertEq(uint256(vm.load(proxy, SIGNER_STORAGE)), 1);
        assertEq(uint256(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 1))), 3);
    }

    function _rejectFresh(address target, bytes memory setup) private {
        bytes memory approval = _approval(address(this), target, setup);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        issuer.createAndMigrateWithSig{gas: 1_500_000}(_list(_ecdsa(owner)), 0, _migration(target, setup), approval);
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
    }

    function _rejectBoth(address target, bytes memory setup) private {
        _rejectFresh(target, setup);
        _direct(_aa());
        PackedUserOperation memory op = _update(_single(1, _code(target, setup)), "", OWNER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA23 reverted",
                abi.encodeWithSelector(AccountAuth.InvalidImplementation.selector)
            )
        );
        _handle(op);
        assertEq(account.authorityHash(), account.initialAuthority());
        assertEq(_target(), implementation);
        assertEq(ep.getNonce(proxy, 0), 0);
    }

    function testYoavBunkerLacksPortableSignerCheck() public {
        address target = _deploy("SimpleBunkerModeAccount.sol:SimpleBunkerModeAccount", abi.encode(EP));
        address[] memory keys = new address[](2);
        keys[0] = other;
        keys[1] = vm.addr(BACKUP_KEY);
        _rejectBoth(target, abi.encodeCall(SimpleBunkerModeAccount.initialize, keys));
    }

    function testLeektBunkerLacksPortableSignerCheck() public {
        address target = _deploy("BunkerAccount.sol:BunkerAccount", "");
        _rejectBoth(target, abi.encodeCall(BunkerAccount.initialize, (other, vm.addr(BACKUP_KEY))));
    }

    function testCompatibilityRequiresExactlyOneNamespaceWordBeforeSetup() public {
        address target = address(new IndependentDestination());
        bytes memory setup = abi.encodeCall(IndependentDestination.initialize, other);
        bytes memory check = abi.encodeCall(AccountAuth.checkSigners, _list(_ecdsa(owner)));
        vm.mockCallRevert(target, check, hex"deadbeef");
        _rejectFresh(target, setup);
        vm.mockCall(target, check, "");
        _rejectFresh(target, setup);
        vm.mockCall(target, check, abi.encodePacked(bytes31(SIGNER_STORAGE)));
        _rejectFresh(target, setup);
        vm.mockCall(target, check, abi.encode(bytes32(0)));
        _rejectFresh(target, setup);
        vm.mockCall(target, check, abi.encode(SIGNER_STORAGE, uint256(0)));
        _rejectFresh(target, setup);
        vm.clearMockedCalls();
        _first(target, setup);
    }

    function testCompatibilityCheckIsStaticForBothPaths() public {
        WritingDestination target = new WritingDestination();
        _rejectBoth(address(target), abi.encodeCall(target.initialize, ()));
        assertFalse(target.written());
    }

    function testDelegatedAddressIsNotAnImplementation() public {
        vm.setEvmVersion("prague");
        vm.signAndAttachDelegation(implementation, OTHER_KEY);
        vm.expectCall(other, abi.encodeWithSelector(AccountAuth.checkSigners.selector), 0);
        _rejectBoth(other, _activate(_ecdsa(owner)));
    }

    function testSetupCannotChangeInheritedKeysOrNonce() public {
        address target = address(new IndependentDestination());
        _rejectFresh(target, abi.encodeCall(IndependentDestination.alterState, false));
        _rejectBoth(target, abi.encodeCall(IndependentDestination.alterState, true));
    }
}
