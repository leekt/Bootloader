// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount, PackedUserOperation} from "account-abstraction/interfaces/IAccount.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {
    ENTRY_POINT_V09,
    UPDATE_VERSION,
    VALIDATION_TYPEHASH,
    EXECUTION_TYPEHASH,
    ATOMIC_BATCH_MODE,
    PENDING_CALLER_SLOT,
    PENDING_EXECUTION_SLOT
} from "../ExampleConstants.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {BatchTransport} from "./BatchTransport.sol";

/// @notice EntryPoint v0.9. Updates commit in validation. Only the application reaches execute.
contract Transport4337 is BatchTransport, IAccount {
    using TransientSlot for TransientSlot.Bytes32Slot;
    using TransientSlot for TransientSlot.AddressSlot;
    using TransientSlot for bytes32;

    function entryPoint() public pure returns (IEntryPoint) {
        return IEntryPoint(ENTRY_POINT_V09);
    }

    function validationUpdateHash(bytes32 userOpHash, bytes calldata execution) public view returns (bytes32) {
        return _typed(
            keccak256(
                abi.encode(
                    VALIDATION_TYPEHASH, UPDATE_VERSION, _account().authorityHash(), userOpHash, keccak256(execution)
                )
            )
        );
    }

    function executionHash(bytes32 userOpHash) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(EXECUTION_TYPEHASH, _account().authorityHash(), userOpHash)));
    }

    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingFunds)
        external
        onlyDelegateCall
        returns (uint256 result)
    {
        require(
            msg.sender == ENTRY_POINT_V09 && msg.sender.code.length != 0 && op.sender == address(this), Unauthorized()
        );
        result = _validate(op, userOpHash);
        if (missingFunds != 0) {
            (bool paid,) = payable(msg.sender).call{value: missingFunds}("");
            (paid); // EntryPoint enforces prefunding.
        }
    }

    function _validate(PackedUserOperation calldata op, bytes32 hash) private returns (uint256) {
        bytes calldata sig = op.signature;
        bool update = bytes4(sig) == UPDATE_VERSION;
        bytes calldata execution = sig[:0];
        bool authorized;
        if (update) {
            if (sig.length < 8) return 1;
            uint256 end = 8 + uint256(uint32(bytes4(sig[4:8])));
            if (end > sig.length) return 1;
            execution = sig[8:end];
            authorized = _valid(validationUpdateHash(hash, execution), sig[end:]);
        } else {
            authorized = _valid(executionHash(hash), sig);
        }

        // Run the same read-only batch checks for a well-formed dummy signature.
        // Never apply an update or arm execution on failed authentication.
        if (!update || op.callData.length != 0) {
            _checkedBatch(op.callData, IERC7821.execute.selector, ATOMIC_BATCH_MODE);
        }
        if (!authorized) return 1;

        if (update) {
            _apply(execution);
            if (op.callData.length == 0) return 0;
            // A nonempty follow-up must still reach this same transport after any update.
            require(
                _account().transportFor(msg.sig) == SELF && _account().executorFor(msg.sender) == SELF
                    && IERC7821(address(this)).supportsExecutionMode(ATOMIC_BATCH_MODE),
                InvalidApplication()
            );
        }
        PENDING_CALLER_SLOT.asAddress().tstore(msg.sender);
        PENDING_EXECUTION_SLOT.asBytes32().tstore(_pendingHash(hash, op.callData));
        return 0;
    }

    function _pendingHash(bytes32 hash, bytes calldata data) private view returns (bytes32) {
        address implementation = ERC1967Utils.getImplementation();
        // A delegated EOA has no proxy slot. Its account checks the actual designation.
        if (implementation == address(0)) implementation = _account().implementation();
        return keccak256(abi.encode(implementation, SELF, hash, keccak256(data)));
    }

    function _authorizeExecution() internal view override {
        require(msg.sender == ENTRY_POINT_V09, Unauthorized());
        bytes32 hash = entryPoint().getCurrentUserOpHash();
        require(hash != 0 && PENDING_EXECUTION_SLOT.asBytes32().tload() == _pendingHash(hash, msg.data), Unauthorized());
    }

    function _afterExecution() internal override {
        PENDING_EXECUTION_SLOT.asBytes32().tstore(0);
        PENDING_CALLER_SLOT.asAddress().tstore(address(0));
    }
}
