// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {DOMAIN_TYPEHASH, EIP712_PREFIX, VERSION_HASH} from "../Constants.sol";
import {Signer, SignerLib} from "../auth/Signer.sol";
import {AccountModular} from "./AccountModular.sol";
import {ENTRY_POINT_V09} from "./ExampleConstants.sol";
import {TransportConfigs} from "./TransportConfigs.sol";

/// @notice Optional EIP-7702 delegate. The implementation fixes the initial ERC-4337 route.
contract Account7702 is AccountModular {
    bytes32 private constant SIGNER_TYPEHASH = keccak256("Signer(address verifier,bytes key)");
    bytes32 private constant INITIALIZE_TYPEHASH =
        keccak256("Initialize4337(address implementation,Signer[] signers)Signer(address verifier,bytes key)");

    address private immutable MODULE;
    address private immutable SENDER_CREATOR;

    constructor(address module4337) {
        require(module4337.code.length != 0, InvalidTransport());
        MODULE = module4337;
        SENDER_CREATOR = address(IEntryPoint(ENTRY_POINT_V09).senderCreator());
    }

    function initialize4337(Signer[] calldata initial) external {
        require(msg.sender == address(this), Unauthorized());
        _initialize(initial);
    }

    function initializeSponsored4337(Signer[] calldata initial, bytes calldata authorization) external {
        require(msg.sender == SENDER_CREATOR, Unauthorized());
        (address signer, ECDSA.RecoverError err,) =
            ECDSA.tryRecoverCalldata(sponsoredSetupHash(address(this), initial), authorization);
        require(err == ECDSA.RecoverError.NoError && signer == address(this), InvalidSignature());
        _initialize(initial);
    }

    /// @dev The EOA approves setup separately from delegation and the incoming signers' first UserOp.
    function sponsoredSetupHash(address eoa, Signer[] calldata initial) public view returns (bytes32) {
        bytes32[] memory hashes = new bytes32[](initial.length);
        for (uint256 i; i < initial.length; ++i) {
            hashes[i] = keccak256(abi.encode(SIGNER_TYPEHASH, initial[i].verifier, keccak256(initial[i].key)));
        }
        bytes32 domain =
            keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256("LeanAccount"), VERSION_HASH, block.chainid, eoa));
        bytes32 message = keccak256(abi.encode(INITIALIZE_TYPEHASH, SELF, keccak256(abi.encodePacked(hashes))));
        return keccak256(abi.encodePacked(EIP712_PREFIX, domain, message));
    }

    function _initialize(Signer[] calldata initial) private {
        require(_activation().value == 0 && _layout().signers.length == 0 && updateNonce() == 0, AlreadyInitialized());
        SignerLib.check(initial);
        // Computing the initial authority checks the actual designation before the first write.
        _activation().value = _authorityHash(initial);
        _setSigners(initial);
        _install(TransportConfigs.erc4337(MODULE));
    }

    function _implementation() internal view override returns (address) {
        require(
            address(this).codehash == keccak256(abi.encodePacked(hex"ef0100", SELF))
                && ERC1967Utils.getImplementation() == address(0),
            Unauthorized()
        );
        return SELF;
    }

    function _reserved(bytes4 s) internal pure override returns (bool) {
        return s == this.initialize4337.selector || s == this.initializeSponsored4337.selector
            || s == this.sponsoredSetupHash.selector || super._reserved(s);
    }

    // Delegates are never proxy destinations.
    function proxiableUUID() external pure override returns (bytes32) {
        revert Unauthorized();
    }

    function checkSigners(Signer[] calldata) external pure override returns (bytes32) {
        revert InvalidImplementation();
    }
}
