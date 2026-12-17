// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {TestPaymasterAcceptAll} from "account-abstraction/test/TestPaymasterAcceptAll.sol";
import {LeanSphincsSigner as PQ} from "lean/test/utils/LeanSphincsSigner.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer, SignerLib} from "../src/auth/Signer.sol";
import {Account7702} from "../src/examples/Account7702.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {Transport4337} from "../src/examples/transports/Transport4337.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract SponsoredSetupTest is AccountSetup {
    uint256 private constant EOA_KEY = 0xe0a;
    Account7702 private delegate;
    Account7702 private wallet;
    TestPaymasterAcceptAll private paymaster;
    Signer[] private initial;

    function setUp() public override {
        vm.setEvmVersion("prague");
        _base();
        _setup4337();
        delegate = Account7702(payable(_deploy("Account7702.sol:Account7702", abi.encode(module4337))));
        wallet = Account7702(payable(vm.addr(EOA_KEY)));
        initial.push(_ecdsa(owner));
        paymaster = new TestPaymasterAcceptAll(ep);
        paymaster.deposit{value: 1 ether}();
    }

    function _attach() private {
        vm.signAndAttachDelegation(address(delegate), EOA_KEY);
        assertEq(address(wallet).code, abi.encodePacked(hex"ef0100", address(delegate)));
    }

    function _assertActive() private view {
        assertEq(wallet.implementation(), address(delegate));
        assertEq(vm.load(address(wallet), ERC1967Utils.IMPLEMENTATION_SLOT), bytes32(0));
        assertEq(abi.encode(wallet.signers()), abi.encode(initial));
        assertEq(wallet.initialAuthority(), keccak256(abi.encode(address(delegate), uint256(0), initial)));
        assertEq(wallet.authorityHash(), wallet.initialAuthority());
        assertEq(wallet.updateNonce(), 0);
        assertEq(wallet.executorFor(EP), module4337);
        assertEq(wallet.transportFor(Transport4337.validateUserOp.selector), module4337);
    }

    function _approvalForSetup() private view returns (bytes memory) {
        return _raw(EOA_KEY, delegate.sponsoredSetupHash(address(wallet), initial));
    }

    function _sponsored(bytes memory approval) private view returns (PackedUserOperation memory op, bytes32 digest) {
        bytes memory setup = abi.encodeCall(Account7702.initializeSponsored4337, (initial, approval));
        // Before delegation, hash with the implementation address EntryPoint will substitute for the marker.
        op = _op(address(wallet), abi.encodePacked(address(delegate), setup), _mark());
        op.paymasterAndData = abi.encodePacked(address(paymaster), uint128(100_000), uint128(0));
        digest = _executionHash(op, keccak256(abi.encode(address(delegate), uint256(0), initial)));
        op.initCode = abi.encodePacked(bytes20(hex"7702"), setup);
    }

    function testSponsoredFirstActionWithIndependentHybridPolicy() public {
        PQ.Key memory key = PQ.keygen(keccak256("sponsored"), 5);
        initial.push(Signer(sphincsVerifier, abi.encodePacked(key.pkSeed, key.pkRoot)));
        bytes memory setup = _approvalForSetup();
        (PackedUserOperation memory op, bytes32 digest) = _sponsored(setup);
        op.signature = bytes.concat(_sig(OWNER_KEY, digest), _pack(PQ.sign(key, digest, 0)));
        _attach();
        assertEq(address(wallet).balance, 0);
        _receipt(op, true);
        _assertActive();
        assertEq(marker.lastCaller(), address(wallet));
        assertEq(address(wallet).balance, 0);
        assertLt(paymaster.getDeposit(), 1 ether);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        wallet.initializeSponsored4337(initial, setup);
    }

    function testSelfSetupAndUserOpRequireSeparateKeys() public {
        _attach();
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        wallet.initialize4337(initial);
        vm.prank(address(wallet));
        vm.expectRevert(SignerLib.NoSigners.selector);
        wallet.initialize4337(new Signer[](0));
        vm.prank(address(wallet));
        wallet.initialize4337(initial);
        _assertActive();
        vm.prank(address(wallet));
        vm.expectRevert(AccountAuth.AlreadyInitialized.selector);
        wallet.initialize4337(initial);
        vm.deal(address(wallet), 1 ether);
        PackedUserOperation memory op = _op(address(wallet), "", _mark());
        op.signature = _sig(OWNER_KEY, _executionHash(op, wallet.authorityHash()));
        _receipt(op, true);
        assertEq(marker.lastCaller(), address(wallet));
        _assertActive();
    }

    function testUnauthorizedSetupAndWrongUserOpUnwindEverything() public {
        bytes memory approval = _approvalForSetup();
        initial[0] = _ecdsa(other);
        (PackedUserOperation memory changed, bytes32 digest) = _sponsored(approval);
        changed.signature = _sig(OTHER_KEY, digest);
        initial[0] = _ecdsa(owner);
        (PackedUserOperation memory wrong, bytes32 validDigest) = _sponsored(approval);
        wrong.signature = _sig(EOA_KEY, validDigest);
        _attach();
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        wallet.initializeSponsored4337(initial, approval);
        vm.expectRevert(
            abi.encodeWithSelector(
                IEntryPoint.FailedOpWithRevert.selector,
                0,
                "AA13 EIP7702 sender init failed",
                abi.encodeWithSelector(AccountUpdates.InvalidSignature.selector)
            )
        );
        _handle(changed);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _handle(wrong);
        assertEq(wallet.initialAuthority(), 0);
        assertEq(wallet.signers().length, 0);
        assertEq(wallet.executorFor(EP), address(0));
        assertEq(ep.getNonce(address(wallet), 0), 0);
        assertEq(marker.hits(), 0);
    }

    function testSetupBindsChainAccountDelegateAndOrder() public {
        // Independent ethers typed data from script/deployment-vectors.cjs.
        vm.chainId(31337);
        assertEq(address(delegate), 0xf1D84b7013C4312Bf129d413FeA6c8dc26eA18eA);
        assertEq(
            delegate.sponsoredSetupHash(address(wallet), initial),
            0xf7d51ca57896028d24bac2dec0f825500ed6c8d24f83fad8ef3b46f6cc8ad9d5
        );
        initial.push(_ecdsa(other));
        bytes32 expected = delegate.sponsoredSetupHash(address(wallet), initial);
        assertNotEq(expected, delegate.sponsoredSetupHash(owner, initial));
        bytes memory init = bytes.concat(vm.getCode("Account7702.sol:Account7702"), abi.encode(module4337));
        Account7702 second = Account7702(payable(_deployCode(init, bytes32(uint256(7)))));
        assertNotEq(expected, second.sponsoredSetupHash(address(wallet), initial));
        Signer[] memory reversed = initial;
        (reversed[0], reversed[1]) = (reversed[1], reversed[0]);
        assertNotEq(expected, delegate.sponsoredSetupHash(address(wallet), reversed));
        vm.signAndAttachDelegation(address(second), EOA_KEY);
        bytes memory wrongDelegate = _raw(EOA_KEY, expected);
        vm.prank(address(ep.senderCreator()));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        wallet.initializeSponsored4337(initial, wrongDelegate);
        assertEq(wallet.signers().length, 0);
        vm.chainId(block.chainid + 1);
        assertNotEq(expected, delegate.sponsoredSetupHash(address(wallet), initial));
    }

    function testDelegateCannotActAsProxyImplementation() public {
        assertEq(AccountUpdates(payable(implementation)).proxiableUUID(), ERC1967Utils.IMPLEMENTATION_SLOT);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        delegate.proxiableUUID();
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        delegate.checkSigners(initial);
        Account7702 asProxy = Account7702(payable(address(new ERC1967Proxy(address(delegate), ""))));
        vm.prank(address(asProxy));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        asProxy.initialize4337(initial);
        vm.prank(address(delegate));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        delegate.initialize4337(initial);
        assertEq(asProxy.signers().length, 0);
        assertEq(delegate.signers().length, 0);
    }

    function testDelegatedWalletCanRotateButCannotMigrate() public {
        _attach();
        vm.prank(address(wallet));
        wallet.initialize4337(initial);
        proxy = address(wallet);
        account = wallet;
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(wallet.authorityHash(), keccak256(abi.encode(address(delegate), uint256(1), _list(_ecdsa(other)))));
        bytes[] memory migration = _updates(_code(implementation, ""));
        bytes memory approval = _sig(OTHER_KEY, _updateHash(wallet, migration, DEADLINE));
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        wallet.execute(OPDATA, _signedData(migration, DEADLINE, approval));
        assertEq(wallet.updateNonce(), 1);
        assertEq(wallet.implementation(), address(delegate));
        assertEq(_target(), address(0));
    }
}
