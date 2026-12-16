// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IHomeHeaders} from "../auth/PortableUpdates.sol";

interface IL1Block {
    function number() external view returns (uint64);
    function hash() external view returns (bytes32);
}

/// @notice Ethereum is the home chain. OP Stack chains expose its latest block through the L1Block predeploy.
/// Identical code everywhere, so one CREATE2 address everywhere. Other chains report no home.
contract HomeHeaders is IHomeHeaders {
    address internal constant OP_L1_BLOCK = 0x4200000000000000000000000000000000000015;

    function latestHomeBlock() external view returns (uint256 number, bytes32 blockHash) {
        if (OP_L1_BLOCK.code.length == 0) return (0, bytes32(0));
        return (IL1Block(OP_L1_BLOCK).number(), IL1Block(OP_L1_BLOCK).hash());
    }
}
