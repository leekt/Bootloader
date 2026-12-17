// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {FrameConstants} from "../../ExampleConstants.sol";
import {Frames} from "./Frames.sol";
import {IFrameVerifier} from "./IFrameVerifier.sol";
import {Signer} from "../../../auth/Signer.sol";
import {ITransportAccount} from "../ITransportAccount.sol";
import {IFrameValidation} from "./IFrameValidation.sol";

/// @notice Pinned EIP-8141 instructions and claim rules, independent of ERC-7913 verification.
/// The account calls this contract statically. It has no access to the account's storage.
contract FrameClaims is IFrameValidation {
    using Frames for address;

    // Runtime of FrameHelper.yul at the pinned EIP-8141 revision.
    bytes32 private constant HELPER_HASH = 0x28968a946939bcc943dde0eb44223e26183ba8a58f4ba3ad1aa1d56bf5cb0131;

    address public immutable frameHelper;
    address public immutable sphincsProof;
    // Mapping inputs for this transport only. They never select an account signer.
    address private immutable secpVerifier;
    address private immutable sphincsVerifier;

    error InvalidFrame();
    error NotDeployed(address dependency);
    error NoFrameVerifier();
    error MissingClaim(address verifier, bytes32 key);

    constructor(address helper, address proof, address secp, address sphincs) {
        require(helper != address(0) && helper.code.length != 0, NotDeployed(helper));
        require(proof != address(0) && proof.code.length != 0, NotDeployed(proof));
        require(secp != address(0) && secp.code.length != 0, NotDeployed(secp));
        require(sphincs != address(0) && sphincs.code.length != 0, NotDeployed(sphincs));
        require(secp != sphincs, InvalidFrame());
        secpVerifier = secp;
        sphincsVerifier = sphincs;
        frameHelper = helper;
        sphincsProof = proof;
    }

    function frameClaim(IERC7913SignatureVerifier verifier, bytes memory key) public view returns (address, bytes32) {
        if (address(verifier) == secpVerifier) {
            if (key.length != 20) return (address(0), 0);
            return (FrameConstants.SECP256K1_VERIFIER, bytes32(uint256(uint160(bytes20(key)))));
        }
        if (address(verifier) == sphincsVerifier) {
            if (key.length != 36) return (address(0), 0);
            return (sphincsProof, keccak256(key));
        }
        (bool ok, bytes memory data) = address(verifier).staticcall(abi.encodeCall(IFrameVerifier.frameClaim, key));
        if (!ok || data.length != 64) return (address(0), 0);
        return abi.decode(data, (address, bytes32));
    }

    function validateFrame() external view returns (uint256 scope) {
        Signer[] memory active = ITransportAccount(msg.sender).signers();
        require(active.length != 0, InvalidFrame());
        uint256 index = frameHelper.txParam(FrameConstants.CURRENT_FRAME_INDEX);
        _requireFinalSelfCall(index + 1);
        _requireClaims(active, frameHelper.txParam(FrameConstants.SIG_HASH));
        scope = frameHelper.frameParam(FrameConstants.ALLOWED_SCOPE, index);
        require(scope != 0, InvalidFrame());
    }

    /// @notice Read only claims for an explicit account update. Zero is reserved for the transaction hash.
    function checkClaims(Signer[] calldata active, bytes32 digest) external view {
        require(digest != 0 && active.length != 0 && frameHelper.codehash == HELPER_HASH, InvalidFrame());
        _requireClaims(active, uint256(digest));
    }

    function _requireClaims(Signer[] memory active, uint256 digest) private view {
        bytes32[] memory seen = new bytes32[](active.length);
        for (uint256 i; i < active.length; ++i) {
            (address proof, bytes32 key) = frameClaim(active[i].verifier, active[i].key);
            require(proof != address(0) && key != 0, NoFrameVerifier());
            bytes32 claim = keccak256(abi.encode(proof, key));
            for (uint256 j; j < i; ++j) {
                require(seen[j] != claim, InvalidFrame());
            }
            seen[i] = claim;
            require(frameHelper.hasClaim(proof, key, digest), MissingClaim(proof, key));
        }
    }

    /// @dev This account permits only a single SENDER self-call after VERIFY.
    function _requireFinalSelfCall(uint256 next) private view {
        require(frameHelper.txParam(FrameConstants.FRAME_COUNT) == next + 1, InvalidFrame());
        require(frameHelper.frameParam(FrameConstants.MODE, next) == FrameConstants.SENDER, InvalidFrame());
        require(frameHelper.frameParam(FrameConstants.RESOLVED_TARGET, next) == uint160(msg.sender), InvalidFrame());
    }
}
