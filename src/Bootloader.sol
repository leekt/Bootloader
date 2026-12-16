// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {BATCH_OPDATA_MODE, EXECUTE_TYPEHASH} from "./Constants.sol";
import {Call, UpdateExecution} from "./IPortableAccount.sol";
import {PortableUpdates} from "./auth/PortableUpdates.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @notice A proxy can rotate its signer list here until it installs a destination account.
contract Bootloader is PortableUpdates, IERC7821 {
    address private immutable FACTORY = msg.sender;
    error Unauthorized();
    error InvalidSignature();
    error InvalidCalls();
    error InvalidSetup();

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _;
    }

    /// @dev Only this call and the ordered signer list are part of the proxy constructor's setup.
    function initializeBootloader(Signer[] calldata initial) external {
        require(msg.sender == FACTORY && address(this).code.length == 0, Unauthorized());
        // The factory has validated this exact list before constructing the proxy.
        _setSigners(initial);
    }

    function signers() external view returns (Signer[] memory) {
        return _signers();
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == BATCH_OPDATA_MODE;
    }

    /// @notice The current signers approve setSigners, migrate, or both in that order.
    /// @dev The factory supplies its caller as route at creation. A later relay must be the signed route.
    function execute(bytes32 mode, bytes calldata executionData) external payable {
        require(supportsExecutionMode(mode) && msg.value == 0, InvalidCalls());
        (Call[] calldata calls, UpdateExecution.OpData calldata op) = UpdateExecution.decode(executionData);
        require(calls.length == 0, InvalidCalls());
        require(
            (msg.sender == FACTORY || msg.sender == op.route) && ERC1967Utils.getImplementation() == SELF,
            Unauthorized()
        );
        Signer[] memory current = _signers();
        bytes32 digest = _typed(
            keccak256(abi.encode(EXECUTE_TYPEHASH, _authorityHash(current), op.route, _hashUpdates(op.updates)))
        );
        require(SignerLib.validate(current, digest, op.authorization), InvalidSignature());

        // The last call may switch the proxy. Never dispatch another call under the new code.
        for (uint256 i; i < op.updates.length; ++i) {
            Address.functionCall(address(this), op.updates[i]);
        }
    }

    /// @dev The original EIP-712 Execute.calls field contains only the ordered updates.
    function _hashUpdates(bytes[] calldata updates) private pure returns (bytes32) {
        if (updates.length == 1) {
            bytes4 selector = bytes4(updates[0]);
            require(selector == this.setSigners.selector || selector == this.migrate.selector, InvalidCalls());
            return keccak256(abi.encode(keccak256(updates[0])));
        }
        require(
            updates.length == 2 && bytes4(updates[0]) == this.setSigners.selector
                && bytes4(updates[1]) == this.migrate.selector,
            InvalidCalls()
        );
        return keccak256(abi.encode(keccak256(updates[0]), keccak256(updates[1])));
    }

    function setSigners(Signer[] calldata next, bytes[] calldata proofs) external onlySelf {
        _replace(next, proofs);
    }

    function migrate(address implementation, bytes calldata initData) external onlySelf {
        _portableMigrate(implementation, initData);
    }

    function _portableMigrate(address implementation, bytes calldata initData) internal override {
        require(initData.length >= 4, InvalidSetup());
        ++_layout().updateNonce;
        _installImplementation(implementation, initData);
    }
}
