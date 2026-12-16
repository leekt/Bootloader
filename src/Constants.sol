// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

// ERC-7201 namespaces. test/Constants.t.sol recomputes each value from its label.
// leanaccount.storage.LeanAccount
bytes32 constant SIGNER_STORAGE = 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00;

// ERC-7821 single atomic batch with opData. The low 22 bytes are reserved as zero here.
bytes32 constant BATCH_OPDATA_MODE = hex"01000000000078210001";

// EIP-712
bytes2 constant EIP712_PREFIX = 0x1901;
bytes32 constant DOMAIN_TYPEHASH =
    keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
bytes32 constant NAME_HASH = keccak256("Bootloader");
bytes32 constant VERSION_HASH = keccak256("1");
bytes32 constant EXECUTE_TYPEHASH = keccak256("Execute(bytes32 state,address route,bytes[] calls)");
bytes32 constant KEY_PROOF_TYPEHASH = keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)");
bytes32 constant PORTABLE_DOMAIN_TYPEHASH =
    keccak256("EIP712Domain(string name,string version,address verifyingContract)");
bytes32 constant PORTABLE_UPDATE_TYPEHASH = keccak256(
    "PortableUpdate(uint256 chainId,bytes32 replaces,bytes32 nextSigners,address implementation,bytes initData)"
);

// CREATE2 through 0x4e59b44847b379578588920cA78FbF26c0B4956C with salt 0. test/HomeSync.t.sol deploys it there.
address constant HOME_HEADERS = 0x3986Fb549b6372b7BcFE137dD64A0A502c99b726;
