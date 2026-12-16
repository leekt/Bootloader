// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1822Proxiable} from "@openzeppelin/contracts/interfaces/draft-IERC1822.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IERC165} from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import {ERC165Checker} from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import {StorageSlot} from "@openzeppelin/contracts/utils/StorageSlot.sol";
import {IAccountSigner} from "./IAccountSigner.sol";
import {ACTIVATION_SLOT} from "./ExampleConstants.sol";
import {PortableUpdates} from "../auth/PortableUpdates.sol";
import {Signer} from "../auth/Signer.sol";

/// @dev Signer and implementation updates for the installed account.
abstract contract AccountUpdates is PortableUpdates, IERC1822Proxiable, IERC165, IAccountSigner {
    error Unauthorized();
    error InvalidUpdates();
    error BadNonce();
    error InvalidSignature();
    error InvalidSetup();
    error Expired();

    event ImplementationUpdated(uint256 indexed nonce, address indexed implementation, bytes32 initHash);

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == type(IERC165).interfaceId || id == type(IAccountSigner).interfaceId;
    }

    function _activation() internal pure returns (StorageSlot.Bytes32Slot storage) {
        return StorageSlot.getBytes32Slot(ACTIVATION_SLOT);
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function authorityHash() public view returns (bytes32) {
        return _authorityHash(_signers());
    }

    function keyProofHash(bytes32 nextSigners, uint256 index) public view returns (bytes32) {
        return _keyProofAt(authorityHash(), nextSigners, index);
    }

    receive() external payable {}

    function proxiableUUID() external view returns (bytes32) {
        require(address(this) == SELF, Unauthorized());
        return ERC1967Utils.IMPLEMENTATION_SLOT;
    }

    function signerHash() public view returns (bytes32) {
        return keccak256(abi.encode(_signers()));
    }

    /// @dev Implementations may disallow an update while other work is pending.
    function _idle() internal view virtual {}

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _idle();
        _;
    }

    /// @dev The portable selector shares the same validation as updateSigners.
    function setSigners(Signer[] calldata next, bytes[] calldata proofs) external {
        updateSigners(next, proofs);
    }

    /// @dev One raw proof per position. Retained pairs require an empty entry.
    function updateSigners(Signer[] calldata next, bytes[] calldata proofs) public onlySelf {
        require(keccak256(msg.data[4:]) == keccak256(abi.encode(next, proofs)), InvalidUpdates());
        _replace(next, proofs);
    }

    /// @notice After installation, an authenticated self-call needs no separate migration signature.
    function migrate(address next, bytes calldata initData) external {
        updateImplementation(next, initData);
    }

    function updateImplementation(address next, bytes calldata initData) public onlySelf {
        _upgrade(next, initData, msg.data);
    }

    function _upgrade(address next, bytes memory initData, bytes calldata raw) private {
        // The external dispatcher or _runUpdates has already checked the selector.
        require(keccak256(raw[4:]) == keccak256(abi.encode(next, initData)), InvalidUpdates());
        _upgradeTo(next, initData);
    }

    function _beforePortableUpdate() internal view override {
        _idle();
    }

    function _portableMigrate(address next, bytes calldata initData) internal override {
        _upgradeTo(next, initData);
    }

    function _upgradeTo(address next, bytes memory initData) private {
        // An account advertising the signer profile must carry the complete ordered list.
        // Other targets define their own authority through an explicit, signed initializer.
        bool compatible = ERC165Checker.supportsInterface(next, type(IAccountSigner).interfaceId);
        require(compatible || initData.length >= 4, InvalidImplementation());
        bytes32 expected = compatible ? signerHash() : bytes32(0);
        uint256 epoch = ++_layout().updateNonce;
        _installImplementation(next, initData);
        require(updateNonce() == epoch, InvalidImplementation());
        if (compatible) {
            IAccountSigner wallet = IAccountSigner(address(this));
            require(
                wallet.signerHash() == expected && keccak256(abi.encode(wallet.signers())) == expected,
                InvalidImplementation()
            );
        }
        emit ImplementationUpdated(epoch, next, keccak256(initData));
    }

    /// @dev Installed implementations may add narrowly scoped, standalone updates.
    function _standaloneUpdate(bytes4 selector) internal pure virtual returns (bool) {
        return _rotation(selector) || _migration(selector);
    }

    function _rotation(bytes4 selector) private pure returns (bool) {
        return selector == this.setSigners.selector || selector == this.updateSigners.selector;
    }

    function _migration(bytes4 selector) private pure returns (bool) {
        return selector == this.migrate.selector || selector == this.updateImplementation.selector;
    }

    /// @notice One update, or signer replacement and then an implementation change.
    function executeUpdates(uint256 nonce, bytes[] calldata calls) external onlySelf {
        require(nonce == updateNonce(), BadNonce());
        require(keccak256(msg.data) == keccak256(abi.encodeCall(this.executeUpdates, (nonce, calls))), InvalidUpdates());
        _runUpdates(calls, true);
    }

    /// @dev Each accepted list advances updateNonce. A change of code must end the signed execution.
    function _runUpdates(bytes[] calldata calls, bool allowMigration) internal {
        require(calls.length == 1 || calls.length == 2, InvalidUpdates());
        bytes4 first = bytes4(calls[0]);
        if (calls.length == 1) {
            require(_standaloneUpdate(first) && (allowMigration || !_migration(first)), InvalidUpdates());
            Address.functionCall(address(this), calls[0]);
            return;
        }
        require(allowMigration && _rotation(first) && _migration(bytes4(calls[1])), InvalidUpdates());
        Address.functionCall(address(this), calls[0]);
        (address next, bytes memory initData) = abi.decode(calls[1][4:], (address, bytes));
        _upgrade(next, initData, calls[1]);
    }
}
