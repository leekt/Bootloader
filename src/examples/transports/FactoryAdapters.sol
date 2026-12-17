// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Signer} from "../../auth/Signer.sol";
import {BootloaderFactory} from "../../BootloaderFactory.sol";

/// @dev Neither adapter issues CREATE2 or verifies an approval. The caller is fixed at deployment.
abstract contract FactoryAdapter {
    BootloaderFactory public immutable factory;
    address private immutable CALLER;

    error Unauthorized();

    constructor(BootloaderFactory target, address caller) {
        require(caller != address(0), Unauthorized());
        factory = target;
        CALLER = caller;
    }

    function createAndMigrateWithSig(
        Signer[] calldata initial,
        uint256 nonce,
        bytes[] calldata updates,
        bytes calldata signatures
    ) external returns (address) {
        require(msg.sender == CALLER, Unauthorized());
        return factory.createAndMigrateWithSig(initial, nonce, updates, signatures);
    }

    function createAndMigrateWithClaim(Signer[] calldata initial, uint256 nonce, bytes[] calldata updates)
        external
        returns (address)
    {
        require(msg.sender == CALLER, Unauthorized());
        return factory.createAndMigrateWithClaim(initial, nonce, updates);
    }
}

contract Factory4337 is FactoryAdapter {
    constructor(BootloaderFactory target, address senderCreator) FactoryAdapter(target, senderCreator) {}
}
