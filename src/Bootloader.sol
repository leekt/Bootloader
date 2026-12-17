// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {BATCH_OPDATA_MODE, EXECUTE_TYPEHASH} from "./Constants.sol";
import {Call, UpdateExecution} from "./IPortableAccount.sol";
import {AccountAuth} from "./auth/AccountAuth.sol";
import {Signer, SignerLib} from "./auth/Signer.sol";

/// @dev Reverts unless every current signer has a distinct claim for the supplied digest.
interface IUpdateClaims {
    function checkClaims(Signer[] calldata current, bytes32 digest) external view;
}

/// @notice A proxy can rotate its signer list here until it installs a destination account.
contract Bootloader is AccountAuth, IERC7821 {
    address private immutable FACTORY = msg.sender;
    // Pin the optional checker and its immutable verifier mappings. A relay cannot choose either.
    IUpdateClaims private constant CLAIMS = IUpdateClaims(0x2Ba43bB562105958f395690F3E592ceeeBeC8a6D);
    bytes32 private constant CLAIMS_HASH = 0xd124dc76e9deccd7af000f68c25f6f46fa863e1f8045456dd76d7de2ee444ed2;

    error Unauthorized();
    error InvalidSignature();
    error InvalidCalls();
    error InvalidSetup();

    modifier onlySelf() {
        require(msg.sender == address(this), Unauthorized());
        _;
    }

    /// @dev The factory validates the list committed in the salt and initializes the proxy immediately after CREATE2.
    function initializeBootloader(Signer[] calldata initial) external {
        require(
            msg.sender == FACTORY && ERC1967Utils.getImplementation() == SELF && _layout().signers.length == 0
                && updateNonce() == 0,
            Unauthorized()
        );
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
        // A single byte cannot be a length-prefixed ERC-7913 signature bundle.
        if (op.authorization.length == 1 && op.authorization[0] == 0x01) {
            require(address(CLAIMS).codehash == CLAIMS_HASH, InvalidSignature());
            CLAIMS.checkClaims(current, digest);
        } else {
            require(SignerLib.validate(current, digest, op.authorization), InvalidSignature());
        }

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
        require(initData.length >= 4, InvalidSetup());
        _installImplementation(implementation, initData);
    }
}
