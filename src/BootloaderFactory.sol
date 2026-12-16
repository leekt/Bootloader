// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {BATCH_OPDATA_MODE} from "./Constants.sol";
import {Call, IPortableAccount} from "./IPortableAccount.sol";
import {Bootloader} from "./Bootloader.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice One CREATE2 issuer for every route. The ordered initial credentials and salt nonce vary by account.
contract BootloaderFactory {
    Bootloader public immutable bootloader = new Bootloader();

    event AccountCreated(address indexed account, bytes32 indexed initialSignerHash);

    function _salt(Signer[] calldata initial, uint256 nonce) private view returns (bytes32) {
        SignerLib.check(initial);
        return keccak256(abi.encode(initial, nonce));
    }

    function _creationCode() private view returns (bytes memory) {
        return bytes.concat(type(ERC1967Proxy).creationCode, abi.encode(address(bootloader), bytes("")));
    }

    function getAddress(Signer[] calldata initial, uint256 nonce) public view returns (address) {
        return Create2.computeAddress(_salt(initial, nonce), keccak256(_creationCode()));
    }

    /// @notice Permissionless deployment only. Existing accounts are returned without a call.
    function create(Signer[] calldata initial, uint256 nonce) external returns (address) {
        return _create(initial, nonce, false);
    }

    /// @notice Deploy and authorize the ordered updates with packed ERC-7913 signatures.
    function createAndMigrateWithSig(
        Signer[] calldata initial,
        uint256 nonce,
        bytes[] calldata updates,
        bytes calldata signatures
    ) external returns (address) {
        // A one-byte authorization is reserved for claims and cannot be a framed signature bundle.
        require(signatures.length != 1, Bootloader.InvalidSignature());
        return _createAndExecute(initial, nonce, updates, signatures);
    }

    /// @notice Deploy and check explicit claims over the same ordered update digest.
    function createAndMigrateWithClaim(Signer[] calldata initial, uint256 nonce, bytes[] calldata updates)
        external
        returns (address)
    {
        return _createAndExecute(initial, nonce, updates, hex"01");
    }

    /// @dev Both routes are fresh-only. A signer-only update leaves the proxy on Bootloader.
    function _createAndExecute(
        Signer[] calldata initial,
        uint256 nonce,
        bytes[] calldata updates,
        bytes memory authorization
    ) private returns (address account) {
        account = _create(initial, nonce, true);
        bytes memory opData = abi.encode(msg.sender, updates, authorization);
        IPortableAccount(account).execute(BATCH_OPDATA_MODE, abi.encode(new Call[](0), opData));
    }

    function _create(Signer[] calldata initial, uint256 nonce, bool fresh) private returns (address account) {
        bytes32 salt = _salt(initial, nonce);
        bytes memory code = _creationCode();
        account = Create2.computeAddress(salt, keccak256(code));
        if (account.code.length != 0) {
            require(!fresh, AccountAuth.AlreadyInitialized());
            return account;
        }
        address deployed = Create2.deploy(0, salt, code);
        assert(deployed == account);
        Bootloader(account).initializeBootloader(initial);
        emit AccountCreated(account, keccak256(abi.encode(initial)));
    }
}
