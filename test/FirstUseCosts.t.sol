// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {console2} from "forge-std/console2.sol";
import {RLP} from "@openzeppelin/contracts/utils/RLP.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {Signer} from "../src/auth/Signer.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

/// @dev Compare cold first uses. Measure the outer transaction separately from EntryPoint's accounting.
contract FirstUseCosts is AccountSetup {
    using RLP for RLP.Encoder;

    uint256 private constant SUBMITTER = 0xb00d;

    function setUp() public override {
        _base();
        _setup4337();
        vm.fee(1 gwei);
        vm.deal(vm.addr(SUBMITTER), 1 ether);
        vm.deal(BUNDLER, 1 ether); // Already-existing beneficiary, separate from transaction payer.
    }

    function testECDSA() public {
        _measure(false);
    }

    function testLeanSphincs() public {
        _measure(true);
    }

    function _sign(LeanSphincsSigner.Key memory key, bytes32 digest) private pure returns (bytes memory) {
        if (key.b == 0) return _sig(OWNER_KEY, digest);
        return _pack(LeanSphincsSigner.sign(key, digest, 0));
    }

    function _measure(bool pq) private {
        LeanSphincsSigner.Key memory key;
        Signer memory initial;
        if (pq) {
            key = LeanSphincsSigner.keygen(keccak256("bootloader measurement"), 5);
            initial = Signer(sphincsVerifier, abi.encodePacked(key.pkSeed, key.pkRoot));
        } else {
            initial = Signer(ecdsaVerifier, abi.encodePacked(owner));
        }

        address sender = issuer.getAddress(_list(initial), 0);
        bytes memory setup =
            abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(initial))), _one(_aa())));
        bytes memory signature = _sign(key, _installationHash(address(adapter4337), initial, implementation, setup));
        assertEq(signature.length, pq ? 5648 : 67);
        bytes memory init = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(
                FactoryAdapter.createAndMigrateWithSig,
                (_list(initial), 0, _migration(implementation, setup), signature)
            )
        );
        vm.deal(sender, 5 ether);
        PackedUserOperation memory op = _op(sender, init, _mark());
        if (pq) {
            op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | 180_000);
            op.preVerificationGas = 250_000;
        }
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _list(initial)));
        op.signature = _sign(key, _executionHash(op, state));
        assertEq(op.signature.length, pq ? 5648 : 67);
        assertEq(sender.code.length, 0);
        _submit(op);
        assertEq(AccountUpdates(payable(sender)).authorityHash(), state);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), sender);
        assertEq(abi.encode(op).length > 8192, pq);
    }

    function _transaction(bytes memory payload) private pure returns (RLP.Encoder memory) {
        return RLP.encoder()
            .push(uint256(0))
            .push(uint256(1 gwei))
            .push(uint256(4_000_000))
            .push(EP)
            .push(uint256(0))
            .push(payload);
    }

    function _submit(PackedUserOperation memory op) private {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        bytes memory payload = abi.encodeCall(ep.handleOps, (ops, payable(BUNDLER)));
        // EIP-155, fixed gas price. Use the same separate transaction payer and beneficiary on Anvil.
        bytes32 hash = keccak256(_transaction(payload).push(block.chainid).push(uint256(0)).push(uint256(0)).encode());
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SUBMITTER, hash);
        bytes memory raw = _transaction(payload).push(2 * block.chainid + 8 + v).push(r).push(s).encode();
        address payer = vm.addr(SUBMITTER);
        // Optional local Anvil cross-check uses these exact transactions and contract addresses.
        if (vm.envOr("BOOTLOADER_EXPORT_COSTS", false)) {
            console2.log("tx", vm.toString(raw));
            console2.log("payer", payer);
            console2.log("proxy", op.sender);
            console2.log("marker", address(marker));
        }
        vm.recordLogs();
        vm.executeTransaction(raw);
        uint256 charged = _readEvent(op, true);
        assertEq(vm.getNonce(payer), 1);
        console2.log("initCode bytes", op.initCode.length);
        console2.log("abi.encode(op) bytes", abi.encode(op).length);
        console2.log("handleOps calldata bytes", payload.length);
        console2.log("UserOperationEvent actualGasUsed", charged);
    }
}
