// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {VmSafe} from "forge-std/Vm.sol";
import {RLP} from "@openzeppelin/contracts/utils/RLP.sol";
import {FrameModel, Secp256k1VerifierModel} from "./FrameModel.sol";
import {FrameConstants as Frames} from "../../src/examples/ExampleConstants.sol";
import {TransportFrames} from "../../src/examples/transports/frames/TransportFrames.sol";
import {FactoryAdapter} from "../../src/examples/transports/FactoryAdapters.sol";
import {AccountSetup} from "./AccountSetup.sol";

/// @dev Replace only the new EVM instructions on Cancun. Even APPROVE must work under STATICCALL.
/// The driver observes the successful APPROVE instruction and applies its protocol effects outside VERIFY.
contract StaticInstructions {
    FrameModel private immutable MODEL;
    uint256 private immutable INDEX;
    address private immutable VALIDATOR;

    constructor(FrameModel model, uint256 index, address validator) {
        VALIDATOR = validator;
        MODEL = model;
        INDEX = index;
    }

    fallback(bytes calldata data) external returns (bytes memory) {
        uint256 arg = uint256(bytes32(data[1:33]));
        uint8 op = uint8(data[0]);
        if (op == Frames.APPROVE) {
            require(address(this) == MODEL.sender() && msg.sender == Frames.ENTRY_POINT);
            require(arg == MODEL.allowedScope() && arg != 0);
            return "";
        }
        require(msg.sender == VALIDATOR && address(this) != MODEL.sender());
        if (op == Frames.TXPARAM) {
            if (arg == Frames.SIG_HASH) return abi.encode(MODEL.sigHash());
            if (arg == Frames.FRAME_COUNT) return abi.encode(INDEX + 2);
            if (arg == Frames.CURRENT_FRAME_INDEX) return abi.encode(INDEX);
        }
        if (op == Frames.FRAMEPARAM) {
            uint256 index = uint256(bytes32(data[33:65]));
            if (index == INDEX + 1 && arg == Frames.RESOLVED_TARGET) return abi.encode(MODEL.sender());
            if (index == INDEX + 1 && arg == Frames.MODE) return abi.encode(Frames.SENDER);
            if (index == INDEX && arg == Frames.ALLOWED_SCOPE) return abi.encode(MODEL.allowedScope());
        }
        if (op == Frames.HASCLAIM) {
            return abi.encode(MODEL.hasClaim(address(uint160(arg)), bytes32(data[33:65]), bytes32(data[65:97])));
        }
        revert("unexpected frame instruction");
    }
}

/// @dev EIP-8141 at ethereum/EIPs 7dbd3287, ECDSA and optional PQ PROOF, optional DEFAULT,
/// self VERIFY and one SENDER. No client, multidimensional gas accounting or fee collection.
abstract contract FrameSetup is AccountSetup {
    using RLP for RLP.Encoder;

    address internal constant SECP = Frames.SECP256K1_VERIFIER;
    uint256 private constant DEFAULT = 0;
    uint256 private constant VERIFY = 1;
    uint256 private constant PROOF = 3;
    uint256 private constant APPROVE_BOTH = 3;
    FrameModel internal model;

    struct Request {
        uint64 nonce;
        bytes deploy;
        bytes action;
        bytes32 authority;
        bytes32 key;
        bytes proof;
        bytes32 pqClaim;
        bytes pqProof;
    }

    error WrongNonce();
    error VerificationFailed(bytes reason);
    error MissingApproval();

    function _setupFrames() internal virtual override {
        super._setupFrames();
        model = new FrameModel();
        vm.etch(SECP, type(Secp256k1VerifierModel).runtimeCode);
    }

    function _frameHeader(uint256 mode, uint256 flags, address to, uint256 gasLimit, uint256 stateLimit)
        private
        pure
        returns (RLP.Encoder memory)
    {
        return RLP.encoder()
            .push(mode)
            .push(flags)
            .push(to)
            .push(RLP.encoder().push(gasLimit).push(stateLimit))
            .push(uint256(0));
    }

    function _frameHash(Request memory req) internal view returns (bytes32) {
        // The proof frame commits to [claim, length], including the zero message for sig_hash.
        RLP.Encoder memory elided = RLP.encoder().push(abi.encodePacked(req.key, bytes32(0))).push(uint256(65));
        RLP.Encoder memory frames = RLP.encoder().push(_frameHeader(PROOF, 0, SECP, 6_000, 0).push(elided));
        if (req.pqClaim != 0) {
            RLP.Encoder memory pq =
                RLP.encoder().push(abi.encodePacked(req.pqClaim, bytes32(0))).push(uint256(36 + 5646));
            frames.push(_frameHeader(PROOF, 0, claims.sphincsProof(), 350_000, 0).push(pq));
        }
        if (req.deploy.length != 0) {
            frames.push(_frameHeader(DEFAULT, 0, address(adapterFrames), 500_000, 1_500_000).push(req.deploy));
        }
        frames.push(
            _frameHeader(VERIFY, APPROVE_BOTH, proxy, 90_000, 0)
                .push(abi.encodeCall(TransportFrames.verifyFrame, req.authority))
        );
        frames.push(_frameHeader(Frames.SENDER, 0, proxy, 300_000, 500_000).push(req.action));
        RLP.Encoder memory fees = RLP.encoder().push(uint256(2 ether)).push(uint256(1 gwei));
        RLP.Encoder memory txData = RLP.encoder()
            .push(block.chainid)
            .push(RLP.encoder())
            .push(uint256(req.nonce))
            .push(proxy)
            .push(frames)
            .push(fees)
            .push(RLP.encoder());
        return keccak256(bytes.concat(hex"06", txData.encode()));
    }

    function _request(bytes memory deploy, bytes memory action, uint256 key)
        internal
        view
        returns (Request memory req)
    {
        bytes32 state = deploy.length == 0
            ? account.authorityHash()
            : keccak256(abi.encode(implementation, uint256(1), _list(_ecdsa(owner))));
        return _request(deploy, action, key, state);
    }

    function _request(bytes memory deploy, bytes memory action, uint256 key, bytes32 state)
        internal
        view
        returns (Request memory req)
    {
        req.nonce = vm.getNonce(proxy);
        req.deploy = deploy;
        req.action = action;
        req.authority = state;
        req.key = bytes32(uint256(uint160(vm.addr(key))));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, _frameHash(req));
        req.proof = abi.encodePacked(v - 27, r, s);
    }

    function _deployment() internal view returns (bytes memory) {
        bytes memory setup = _setup(_one(_frames()));
        return abi.encodeCall(
            FactoryAdapter.createAndMigrateWithSig,
            (
                _list(_ecdsa(owner)),
                0,
                _migration(implementation, setup),
                _approval(address(adapterFrames), implementation, setup)
            )
        );
    }

    /// @dev An external boundary lets invalid transactions unwind the entire modeled prefix, including DEFAULT.
    function processFrame(Request calldata req) external returns (bool, bytes memory) {
        require(msg.sender == address(this));
        require(req.nonce == vm.getNonce(proxy), WrongNonce());
        require(req.proof.length == 65);
        model.begin(proxy, _frameHash(req));
        model.proofFrame(SECP, req.key, 0, req.proof);
        uint256 index = 1;
        if (req.pqClaim != 0) {
            require(req.pqProof.length == 36 + 5646);
            model.proofFrame(claims.sphincsProof(), req.pqClaim, 0, req.pqProof);
            ++index;
        } else {
            require(req.pqProof.length == 0);
        }
        if (req.deploy.length != 0) {
            vm.prank(FRAME_CALLER, FRAME_CALLER);
            (bool created, bytes memory result) = address(adapterFrames).call(req.deploy);
            require(created && abi.decode(result, (address)) == proxy);
            ++index;
        }
        require(proxy.code.length != 0);
        model.verifyFrame(APPROVE_BOTH);
        _verify(index, req.authority);
        vm.prank(proxy);
        model.approve(APPROVE_BOTH);
        require(model.senderApproved() && model.payer() == proxy);
        vm.setNonce(proxy, vm.getNonce(proxy) + 1);
        vm.prank(proxy, proxy);
        return proxy.call(req.action);
    }

    function _verify(uint256 index, bytes32 authority) internal {
        address helper = claims.frameHelper();
        vm.etch(helper, address(new StaticInstructions(model, index, address(claims))).code);
        vm.startStateDiffRecording();
        vm.prank(FRAME_CALLER, FRAME_CALLER);
        (bool ok, bytes memory reason) = proxy.staticcall(abi.encodeCall(TransportFrames.verifyFrame, authority));
        VmSafe.AccountAccess[] memory trace = vm.stopAndReturnStateDiff();
        require(ok, VerificationFailed(reason));
        bytes32 approve = keccak256(abi.encodePacked(Frames.APPROVE, APPROVE_BOTH));
        for (uint256 i; i < trace.length; ++i) {
            VmSafe.AccountAccess memory a = trace[i];
            if (
                a.kind == VmSafe.AccountAccessKind.DelegateCall && a.account == helper && !a.reverted
                    && keccak256(a.data) == approve
            ) return;
        }
        revert MissingApproval();
    }

    function _sender(bytes memory action) internal returns (bytes memory result) {
        Request memory req = _request("", action, OWNER_KEY);
        bool success;
        (success, result) = this.processFrame(req);
        assertTrue(success);
        assertEq(vm.getNonce(proxy), req.nonce + 1);
    }
}
