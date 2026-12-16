// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {BATCH_OPDATA_MODE} from "./Constants.sol";
import {Signer} from "./auth/Signer.sol";

/// @notice Shared account ABI before and after installing a compatible implementation.
/// @dev For BATCH_OPDATA_MODE, execute takes abi.encode(Call[], abi.encode(route, updates, authorization)).
/// Updates are setSigners, migrate, or both in order. Implementations define the authorization bytes
/// and may accept additional updates. Bootloader requires an empty Call[] and framed signatures or
/// the single byte 0x01 to check explicit claims over the same update digest.
interface IPortableAccount is IERC7821 {
    function signers() external view returns (Signer[] memory);
    function updateNonce() external view returns (uint256);
    /// @dev Call on the implementation itself to check the signer storage namespace.
    function checkSigners(Signer[] calldata proposed) external view returns (bytes32);
    function setSigners(Signer[] calldata next, bytes[] calldata proofs) external;
    function migrate(address implementation, bytes calldata initData) external;
}

struct Call {
    address target;
    uint256 value;
    bytes data;
}

/// @dev ABI tuples are encoded as their individual fields, without a leading struct offset.
library UpdateExecution {
    struct Batch {
        Call[] calls;
        bytes opData;
    }

    struct OpData {
        address route;
        bytes[] updates;
        bytes authorization;
    }

    error InvalidExecutionData();

    function encodeOpData(address route, bytes[] calldata updates, bytes calldata authorization)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(route, updates, authorization);
    }

    /// @dev Keep nested updates and signatures in calldata. Check the two tuple heads before reading
    /// their fields, then require the entire call to match the canonical encoding before using it.
    function decode(bytes calldata executionData) internal pure returns (Call[] calldata calls, OpData calldata op) {
        require(executionData.length >= 64 && bytes32(executionData) == bytes32(uint256(64)), InvalidExecutionData());
        Batch calldata batch;
        assembly ("memory-safe") { batch := executionData.offset }
        calls = batch.calls;
        bytes calldata raw = batch.opData;
        require(raw.length >= 96, InvalidExecutionData());
        assembly ("memory-safe") { op := raw.offset }
        bytes memory canonical = abi.encode(calls, encodeOpData(op.route, op.updates, op.authorization));
        require(
            keccak256(msg.data) == keccak256(abi.encodeCall(IERC7821.execute, (BATCH_OPDATA_MODE, canonical))),
            InvalidExecutionData()
        );
    }
}
