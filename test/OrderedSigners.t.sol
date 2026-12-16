// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {TransportConfigs} from "../src/examples/TransportConfigs.sol";
import {FactoryAdapter} from "../src/examples/transports/FactoryAdapters.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {FrameClaims} from "../src/examples/transports/frames/FrameClaims.sol";
import {DelegationSetup, IMetaMask} from "./helpers/DelegationSetup.sol";
import {FrameSetup} from "./helpers/FrameSetup.sol";

contract OrderedSignersTest is FrameSetup, DelegationSetup {
    function _select(Signer[] memory list) private {
        proxy = issuer.getAddress(list, 0);
        account = AccountModular(payable(proxy));
        vm.deal(proxy, 5 ether);
    }

    function _hybrid(PQ.Key memory pq) private returns (Signer[] memory list) {
        list = new Signer[](2);
        list[0] = _ecdsa(owner);
        list[1] = Signer(sphincsVerifier, abi.encodePacked(pq.pkSeed, pq.pkRoot));
        _select(list);
    }

    function _approvalFor(PQ.Key memory pq, bytes32 digest) private pure returns (bytes memory) {
        return bytes.concat(_sig(OWNER_KEY, digest), _pack(PQ.sign(pq, digest, 0)));
    }

    function _installCalls(Signer[] memory list, AccountModular.Transport[] memory routes)
        private
        view
        returns (bytes[] memory)
    {
        bytes memory init = abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(list)), routes));
        return _migration(implementation, init);
    }

    function _start(PQ.Key memory pq, AccountModular.Transport[] memory routes) private {
        Signer[] memory list = _hybrid(pq);
        bytes[] memory calls = _installCalls(list, routes);
        bytes32 hash = _bootHash(proxy, address(this), list, 0, calls);
        issuer.createAndMigrateWithSig(list, 0, calls, _approvalFor(pq, hash));
    }

    function testFirstUseAndValidationUpdateBothRequireTheFullHybridAuthority() public {
        PQ.Key memory pq = PQ.keygen(keccak256("first user op"), 5);
        Signer[] memory list = _hybrid(pq);
        bytes[] memory calls = _installCalls(list, _one(_aa()));
        bytes32 setup = _bootHash(proxy, address(adapter4337), list, 0, calls);
        bytes memory approval = _approvalFor(pq, setup);
        bytes memory init = abi.encodePacked(
            address(adapter4337), abi.encodeCall(FactoryAdapter.createAndMigrateWithSig, (list, 0, calls, approval))
        );
        PackedUserOperation memory op = _op(proxy, init, _mark());
        op.accountGasLimits = bytes32((uint256(2_500_000) << 128) | 180_000);
        op.preVerificationGas = 260_000;
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), list));
        bytes32 hash = _executionHash(op, state);
        assertNotEq(hash, setup);
        op.signature = approval;
        _badUserOp(op);
        assertEq(proxy.code.length, 0);
        op.signature = _sig(OWNER_KEY, hash);
        _badUserOp(op);
        op.signature = _approvalFor(pq, hash);
        _receipt(op, true);
        assertEq(account.authorityHash(), state);
        assertEq(marker.hits(), 1);

        // Both old keys approve dropping PQ. An application revert cannot undo validation.
        bytes memory change = _single(1, _keys(_ecdsa(owner)));
        op = _op(proxy, "", _app(abi.encodeCall(marker.fail, ())));
        op.accountGasLimits = bytes32((uint256(1_200_000) << 128) | 180_000);
        op.preVerificationGas = 160_000;
        hash = Transport4337(proxy).validationUpdateHash(ep.getUserOpHash(op), change);
        bytes memory prefix = abi.encodePacked(bytes4("BL01"), uint32(change.length), change);
        op.signature = bytes.concat(prefix, _sig(OWNER_KEY, hash));
        _badUserOp(op);
        assertEq(account.authorityHash(), state);
        op.signature = bytes.concat(prefix, _approvalFor(pq, hash));
        _receipt(op, false);
        assertEq(account.updateNonce(), 2);
        assertEq(abi.encode(account.signers()), abi.encode(_list(_ecdsa(owner))));
        _receipt(_ordinary(), true);
        assertEq(marker.hits(), 2);
        assertEq(ep.getNonce(proxy, 0), 3);
        assertEq(account.updateNonce(), 2);
    }

    function _badUserOp(PackedUserOperation memory op) private {
        uint256 nonce = ep.getNonce(proxy, 0);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(op);
        assertEq(ep.getNonce(proxy, 0), nonce);
    }

    function testMetaMaskDelegationRequiresEverySignerInOrder() public {
        _deployManager();
        _deployEnforcers();
        PQ.Key memory pq = PQ.keygen(keccak256("permission"), 5);
        AccountModular.Transport[] memory routes = new AccountModular.Transport[](2);
        routes[0] = TransportConfigs.erc7710(module7710);
        routes[1] = TransportConfigs.erc1271(_deploy("Transport1271.sol:Transport1271", ""));
        _start(pq, routes);
        bytes32 hash = keccak256("application");
        bytes32 digest = _typed(
            proxy,
            keccak256(
                abi.encode(
                    keccak256("AccountSignature(bytes32 state,address caller,bytes32 hash)"),
                    account.authorityHash(),
                    address(this),
                    hash
                )
            )
        );
        bytes memory signed = _approvalFor(pq, digest);
        assertEq(IERC1271(proxy).isValidSignature(hash, _sig(OWNER_KEY, digest)), bytes4(0xffffffff));
        assertEq(IERC1271(proxy).isValidSignature(hash, bytes.concat(signed, hex"00")), bytes4(0xffffffff));
        assertEq(IERC1271(proxy).isValidSignature(hash, signed), IERC1271.isValidSignature.selector);
        bytes memory action = abi.encodePacked(address(marker), uint256(0), abi.encodeCall(marker.mark, ()));
        IMetaMask.Delegation memory grant = _exactGrant(proxy, address(this), EXACT, action);
        digest = _typed(proxy, _delegationMessage(grant));
        bytes memory ecdsa = _sig(OWNER_KEY, digest);
        bytes memory sphincs = _pack(PQ.sign(pq, digest, 0));
        grant.signature = ecdsa;
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        Address.functionCall(address(MM), _redemption(_context(grant), 0, action));
        grant.signature = bytes.concat(sphincs, ecdsa);
        vm.expectRevert(IMetaMask.InvalidERC1271Signature.selector);
        Address.functionCall(address(MM), _redemption(_context(grant), 0, action));
        assertEq(marker.hits(), 0);
        grant.signature = bytes.concat(ecdsa, sphincs);
        Address.functionCall(address(MM), _redemption(_context(grant), 0, action));
        assertEq(account.updateNonce(), 1);
        assertEq(marker.hits(), 1);
        assertEq(marker.lastCaller(), proxy);
        assertEq(account.signers().length, 2);
    }

    function testFramesRequiresBothNativeClaimsOverOneTransaction() public {
        PQ.Key memory pq = PQ.keygen(keccak256("hybrid frames"), 5);
        Signer[] memory list = _hybrid(pq);
        bytes[] memory calls = _installCalls(list, _one(_frames()));
        bytes32 setup = _bootHash(proxy, address(adapterFrames), list, 0, calls);
        bytes memory deploy =
            abi.encodeCall(FactoryAdapter.createAndMigrateWithSig, (list, 0, calls, _approvalFor(pq, setup)));
        bytes32 authority = keccak256(abi.encode(implementation, uint256(1), list));
        Request memory req = _request(deploy, abi.encodeCall(AccountUpdates.signerHash, ()), OWNER_KEY, authority);
        bytes32 claim = keccak256(list[1].key);
        vm.expectRevert(
            abi.encodeWithSelector(
                VerificationFailed.selector,
                abi.encodeWithSelector(FrameClaims.MissingClaim.selector, claims.sphincsProof(), claim)
            )
        );
        this.processFrame(req);
        assertEq(proxy.code.length, 0);
        req.pqClaim = claim;
        bytes32 digest = _frameHash(req);
        assertNotEq(digest, setup);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        req.proof = abi.encodePacked(v - 27, r, s);
        req.pqProof = bytes.concat(list[1].key, PQ.sign(pq, digest, 0));
        (bool success, bytes memory result) = this.processFrame(req);
        assertTrue(success);
        assertEq(abi.decode(result, (bytes32)), keccak256(abi.encode(list)));
        assertEq(account.authorityHash(), authority);
        assertTrue(model.senderApproved());
        assertEq(model.payer(), proxy);
        assertEq(account.updateNonce(), 1);
    }

    function testAddPQAndMigrateAfterUnsignedDeployment() public {
        Signer[] memory initial = _list(_ecdsa(owner));
        assertEq(issuer.create(initial, 0), proxy);
        PQ.Key memory pq = PQ.keygen(keccak256("incoming proof"), 5);
        Signer[] memory next = new Signer[](2);
        next[0] = initial[0];
        next[1] = Signer(sphincsVerifier, abi.encodePacked(pq.pkSeed, pq.pkRoot));
        bytes32 before = keccak256(abi.encode(address(core), uint256(0), initial));
        bytes memory raw = PQ.sign(pq, _proofDigest(before, next, 1), 0);
        bytes[] memory proofs = new bytes[](2);
        bytes[] memory calls = new bytes[](2);
        calls[1] = _installCalls(next, _one(_aa()))[0];
        // Possession proofs are raw. A framed proof is invalid even when the old list approved it.
        proofs[1] = _pack(raw);
        calls[0] = abi.encodeCall(Bootloader.setSigners, (next, proofs));
        bytes memory sig = _sig(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, calls));
        vm.expectRevert(abi.encodeWithSelector(AccountAuth.InvalidProof.selector, 1));
        Bootloader(proxy).execute(OPDATA, _bootData(address(this), calls, sig));
        assertEq(account.updateNonce(), 0);
        assertEq(abi.encode(account.signers()), abi.encode(initial));
        assertEq(_target(), address(core));

        proofs[1] = raw;
        calls[0] = abi.encodeCall(Bootloader.setSigners, (next, proofs));
        sig = _sig(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, calls));
        Bootloader(proxy).execute(OPDATA, _bootData(address(this), calls, sig));
        assertEq(account.updateNonce(), 2);
        assertEq(_target(), implementation);
        assertEq(abi.encode(account.signers()), abi.encode(next));
        assertEq(account.initialAuthority(), keccak256(abi.encode(implementation, uint256(2), next)));
        assertEq(ep.getNonce(proxy, 0), 0);
        assertEq(issuer.create(initial, 0), proxy);
        assertEq(account.updateNonce(), 2);
    }
}
