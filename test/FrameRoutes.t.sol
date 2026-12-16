// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {LeanSphincsSigner} from "lean/test/utils/LeanSphincsSigner.sol";
import {FrameModel} from "./helpers/FrameModel.sol";
import {StandardOnly} from "./helpers/StandardOnly.sol";
import {Signer} from "../src/auth/Signer.sol";
import {FrameClaims} from "../src/examples/transports/frames/FrameClaims.sol";
import {IFrameVerifier} from "../src/examples/transports/frames/IFrameVerifier.sol";
import {FrameConstants as Frames} from "../src/examples/ExampleConstants.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {TransportFrames} from "../src/examples/transports/frames/TransportFrames.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

/// @dev Distinct ERC-7913 credentials may resolve to the same protocol claim.
contract AliasVerifier is StandardOnly, IFrameVerifier {
    function frameClaim(bytes calldata key) external pure returns (address, bytes32) {
        return (Frames.SECP256K1_VERIFIER, bytes32(uint256(uint160(bytes20(key)))));
    }
}

contract CrossChainDeploymentTest is FrameSetup {
    // Each route gets an independent deployment from the same clean snapshot.
    function setUp() public override {}

    function testOneCreate2IssuerAcrossRoutesAndChains() public {
        uint256 blank = vm.snapshotState();
        vm.chainId(1);
        _base();
        _setup4337();
        address predicted = proxy;
        address deployer = address(issuer);
        address boot = address(core);
        bytes32 expectedSigner = keccak256(abi.encode(_list(_ecdsa(owner))));
        assertEq(address(claims), address(0));
        _receipt(_firstOp(), true);
        assertEq(_target(), implementation);
        assertEq(account.executorFor(EP), module4337);
        assertEq(account.executorFor(proxy), address(0));
        assertEq(account.signerHash(), expectedSigner);
        assertEq(account.updateNonce(), 1);

        assertTrue(vm.revertToState(blank));
        vm.chainId(424242);
        assertEq(EP.code.length, 0);
        assertEq(deployer.code.length, 0);
        _base();
        _setupFrames();
        assertEq(proxy, predicted);
        assertEq(address(issuer), deployer);
        assertEq(address(core), boot);
        assertEq(proxy.code.length, 0);
        bytes memory read = abi.encodeCall(AccountUpdates.signerHash, ());
        Request memory request = _request(_deployment(), read, OWNER_KEY);
        assertEq(request.nonce, 0);
        vm.expectCall(claims.frameHelper(), abi.encodePacked(Frames.FRAMEPARAM, Frames.ALLOWED_SCOPE, uint256(2)), 1);
        (bool success, bytes memory result) = this.processFrame(request);
        assertTrue(success);
        assertEq(abi.decode(result, (bytes32)), expectedSigner);
        assertEq(_target(), implementation);
        assertEq(account.transportFor(TransportFrames.verifyFrame.selector), moduleFrames);
        assertEq(account.executorFor(EP), address(0));
        assertEq(account.initialAuthority(), request.authority);
        assertEq(account.authorityHash(), request.authority);
        assertEq(account.updateNonce(), 1);
        assertEq(vm.getNonce(proxy), 2); // CREATE2 starts at one, APPROVE then increments.
        assertEq(EP.code.length, 0);
        assertEq(abi.decode(_sender(read), (bytes32)), expectedSigner);

        assertTrue(vm.revertToState(blank));
        vm.chainId(10);
        _base();
        _setupFrames();
        assertEq(proxy, predicted);
        assertEq(address(issuer), deployer);
        _direct(_frames());
        assertEq(account.signerHash(), expectedSigner);
        assertEq(account.updateNonce(), 1);
        assertEq(EP.code.length, 0);
    }
}

contract FrameDependenciesTest is FrameSetup {
    function testFrameClaimsUsesSeparateDeployments() public view {
        assertEq(claims.frameHelper(), 0xA2fcEc790FF370fa2F9B1725c64aAAc57174615c);
        assertEq(claims.sphincsProof(), 0x160746835CA2A7e90ce989c79440b67aDF946c13);
        assertEq(claims.frameHelper().code.length, 97);
        assertEq(claims.sphincsProof().code.length, 5_555);
        assertEq(vm.getNonce(address(claims)), 1); // No child contracts created in the constructor.
        assertEq(address(TransportFrames(moduleFrames).frameLogic()), address(claims));
    }

    function testInjectedLeanSphincsVerifierChecksRealProof() public {
        LeanSphincsSigner.Key memory signer = LeanSphincsSigner.keygen(keccak256("frame proof"), 5);
        bytes memory key = abi.encodePacked(signer.pkSeed, signer.pkRoot);
        (address proof, bytes32 claim) = claims.frameClaim(sphincsVerifier, key);
        assertEq(proof, claims.sphincsProof());
        assertEq(claim, keccak256(key));
        bytes32 digest = keccak256("frame transaction");
        bytes memory payload = bytes.concat(key, LeanSphincsSigner.sign(signer, digest, 0));
        model.begin(proxy, digest);
        model.proofFrame(proof, claim, 0, payload);
        assertTrue(model.hasClaim(proof, claim, digest));
        model.begin(proxy, keccak256("another transaction"));
        vm.expectRevert(abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold"));
        model.proofFrame(proof, claim, 0, payload);
    }

    function testFrameClaimsRejectsMissingDependencies() public {
        address helper = claims.frameHelper();
        address proof = claims.sphincsProof();
        vm.expectRevert(abi.encodeWithSelector(FrameClaims.NotDeployed.selector, address(0)));
        new FrameClaims(address(0), proof, address(ecdsaVerifier), address(sphincsVerifier));
        vm.expectRevert(abi.encodeWithSelector(FrameClaims.NotDeployed.selector, other));
        new FrameClaims(other, proof, address(ecdsaVerifier), address(sphincsVerifier));
        vm.expectRevert(abi.encodeWithSelector(FrameClaims.NotDeployed.selector, address(0)));
        new FrameClaims(helper, address(0), address(ecdsaVerifier), address(sphincsVerifier));
        vm.expectRevert(abi.encodeWithSelector(FrameClaims.NotDeployed.selector, other));
        new FrameClaims(helper, other, address(ecdsaVerifier), address(sphincsVerifier));
    }
}

contract FrameRoutesTest is FrameSetup {
    function testAuthenticatedSenderMigratesWithoutAnotherSignature() public {
        _direct(_aa(), _frames());
        bytes32 initial = account.initialAuthority();
        bytes32 expectedSigner = account.signerHash();
        address target = nextImplementation;
        vm.prank(owner);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.migrate(target, "");
        vm.prank(address(issuer));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.migrate(target, "");

        Request memory req = _request("", abi.encodeCall(AccountUpdates.migrate, (target, "")), OWNER_KEY);
        vm.expectCall(claims.frameHelper(), abi.encodePacked(Frames.TXPARAM, Frames.CURRENT_FRAME_INDEX), 1);
        vm.expectCall(claims.frameHelper(), abi.encodePacked(Frames.FRAMEPARAM, Frames.ALLOWED_SCOPE, uint256(1)), 1);
        (bool success,) = this.processFrame(req);
        assertTrue(success);
        assertEq(_target(), target);
        assertEq(account.updateNonce(), 2);
        assertEq(account.initialAuthority(), initial);
        assertEq(account.signerHash(), expectedSigner);
        vm.expectRevert(WrongNonce.selector);
        this.processFrame(req);
    }

    function testSelfMigrationRequiresCanonicalDataAndSuccessfulSetup() public {
        _direct(_aa(), _frames());
        bytes memory action = abi.encodeCall(AccountUpdates.migrate, (nextImplementation, ""));
        Request memory req = _request("", bytes.concat(action, hex"00"), OWNER_KEY);
        (bool success, bytes memory cause) = this.processFrame(req);
        assertFalse(success);
        assertEq(cause, abi.encodeWithSelector(AccountUpdates.InvalidUpdates.selector));
        req = _request("", abi.encodeCall(AccountUpdates.migrate, (nextImplementation, hex"deadbeef")), OWNER_KEY);
        (success,) = this.processFrame(req);
        assertFalse(success);
        assertEq(_target(), implementation);
        assertEq(account.authorityHash(), account.initialAuthority());
        assertEq(account.updateNonce(), 1);
        assertEq(vm.getNonce(proxy), req.nonce + 1);
    }

    function testVerifyRequiresScopeAndOneFinalSenderSelfCall() public {
        _direct(_frames());
        Request memory req = _request("", _code(nextImplementation, ""), OWNER_KEY);
        uint256 current = 1;
        uint256 next = current + 1;
        _rejectParam(req, abi.encodePacked(Frames.TXPARAM, Frames.FRAME_COUNT), next + 2);
        _rejectParam(req, abi.encodePacked(Frames.FRAMEPARAM, Frames.MODE, next), 0);
        _rejectParam(req, abi.encodePacked(Frames.FRAMEPARAM, Frames.RESOLVED_TARGET, next), uint160(other));
        _rejectParam(req, abi.encodePacked(Frames.FRAMEPARAM, Frames.ALLOWED_SCOPE, current), 0);
        assertEq(vm.getNonce(proxy), req.nonce);
        assertEq(_target(), implementation);
        assertEq(account.updateNonce(), 1);
    }

    function _rejectParam(Request memory req, bytes memory query, uint256 value) private {
        vm.mockCall(claims.frameHelper(), query, abi.encode(value));
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector, abi.encodeWithSelector(FrameClaims.InvalidFrame.selector)
            )
        );
        this.processFrame(req);
        vm.clearMockedCalls();
    }

    function testPinnedFrameHashMatchesIndependentEthersRlp() public {
        vm.chainId(31337);
        _direct(_aa(), _frames());
        Request memory req = _request("", abi.encodeCall(AccountUpdates.signerHash, ()), OWNER_KEY);
        assertEq(req.nonce, 1);
        assertEq(_frameHash(req), 0x979c5a682eb0ae7568b1091421ac4fdfd5214b7cc38d18d46cc09df5aedc0fbc);
    }

    function testVerifyUsesOnlyTheCurrentProxySignerAfterRotation() public {
        _direct(_frames());
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        bytes memory action = abi.encodeCall(AccountUpdates.signerHash, ());
        // Both requests commit to the new authority and the same fresh protocol nonce.
        Request memory former = _request("", action, OWNER_KEY);
        Request memory current = _request("", action, OTHER_KEY);
        bytes memory cause =
            abi.encodeWithSelector(FrameClaims.MissingClaim.selector, SECP, bytes32(uint256(uint160(other))));
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, cause));
        this.processFrame(former);
        (bool ok, bytes memory result) = this.processFrame(current);
        assertTrue(ok);
        assertEq(abi.decode(result, (bytes32)), keccak256(abi.encode(_list(_ecdsa(other)))));
        assertEq(vm.getNonce(proxy), current.nonce + 1);
    }

    function testExternalFrameValidatorRejectsAnUnresolvableVerifier() public {
        _direct(_aa(), _frames());
        Signer memory next = Signer(new StandardOnly(), hex"1234");
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = abi.encodePacked(
            bytes1(0xa5), keccak256(next.key), account.keyProofHash(keccak256(abi.encode(_list(next))), 0)
        );
        _signed(_updates(abi.encodeCall(AccountUpdates.updateSigners, (_list(next), proofs))), OWNER_KEY);
        Request memory r = _request("", abi.encodeCall(AccountUpdates.signerHash, ()), OWNER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector, abi.encodeWithSelector(FrameClaims.NoFrameVerifier.selector)
            )
        );
        this.processFrame(r);
        assertEq(vm.getNonce(proxy), r.nonce);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(next))));
    }

    function testOneFrameClaimCannotCoverTwoDistinctSignerPairs() public {
        _direct(_frames());
        Signer[] memory next = new Signer[](2);
        next[0] = _ecdsa(owner);
        next[1] = Signer(new AliasVerifier(), abi.encodePacked(owner));
        bytes[] memory proofs = new bytes[](2);
        proofs[1] = abi.encodePacked(
            bytes1(0xa5), keccak256(next[1].key), account.keyProofHash(keccak256(abi.encode(next)), 1)
        );
        bytes memory call = abi.encodeCall(AccountUpdates.updateSigners, (next, proofs));
        _signed(_updates(call), OWNER_KEY);
        Request memory req = _request("", abi.encodeCall(AccountUpdates.signerHash, ()), OWNER_KEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector, abi.encodeWithSelector(FrameClaims.InvalidFrame.selector)
            )
        );
        this.processFrame(req);
        assertEq(vm.getNonce(proxy), req.nonce);
        assertEq(abi.encode(account.signers()), abi.encode(next));
        assertEq(account.updateNonce(), 2);
    }

    function testInvalidClaimUnwindsDefaultInstallation() public {
        Request memory wrong = _request(_deployment(), _code(nextImplementation, ""), OTHER_KEY);
        bytes memory cause =
            abi.encodeWithSelector(FrameClaims.MissingClaim.selector, SECP, bytes32(uint256(uint160(owner))));
        vm.expectRevert(abi.encodeWithSelector(VerificationFailed.selector, cause));
        this.processFrame(wrong);
        assertEq(proxy.code.length, 0);
        assertEq(vm.getNonce(proxy), 0);
        assertEq(_target(), address(0));
    }

    function testProofBindsSenderDataAndProtocolNonce() public {
        _direct(_aa(), _frames());
        Request memory request = _request("", _code(nextImplementation, ""), OWNER_KEY);
        request.action = _remove(moduleFrames);
        vm.expectRevert(abi.encodeWithSelector(FrameModel.Invalid.selector, "a claim does not hold"));
        this.processFrame(request);
        assertEq(account.updateNonce(), 1);
        assertEq(vm.getNonce(proxy), request.nonce);
        request.action = _code(nextImplementation, "");
        (bool ok,) = this.processFrame(request);
        assertTrue(ok);
        assertEq(_target(), nextImplementation);
        vm.expectRevert(WrongNonce.selector);
        this.processFrame(request);
        assertEq(account.updateNonce(), 2);
    }

    function testFrameApprovalExpiresAcross4337RemovalEvenIfNonceUnchanged() public {
        _direct(_aa(), _frames());
        Request memory stale = _request("", _remove(moduleFrames), OWNER_KEY);
        _receipt(_update(_single(1, _remove(module4337)), "", OWNER_KEY), true);
        assertEq(account.executorFor(EP), address(0));
        assertEq(vm.getNonce(proxy), stale.nonce);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector, abi.encodeWithSelector(TransportFrames.StaleAuthority.selector)
            )
        );
        this.processFrame(stale);
        assertEq(_target(), implementation);
        assertEq(vm.getNonce(proxy), stale.nonce);
        assertEq(account.updateNonce(), 2);
    }

    function testRevertingSenderHasNoSecondActionAndDoesNotUndoApproval() public {
        _direct(_frames());
        Request memory r = _request("", _code(nextImplementation, hex"deadbeef"), OWNER_KEY);
        (bool ok,) = this.processFrame(r);
        assertFalse(ok);
        assertEq(vm.getNonce(proxy), r.nonce + 1);
        assertEq(account.updateNonce(), 1);
        assertEq(_target(), implementation);
        assertEq(marker.hits(), 0);
        vm.expectRevert(WrongNonce.selector);
        this.processFrame(r);
    }
}
