// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {IPortableAccount, Call, UpdateExecution} from "../src/IPortableAccount.sol";
import {Signer} from "../src/auth/Signer.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {BatchExecution} from "../src/examples/BatchExecution.sol";
import {AccountSetup, Marker} from "./helpers/AccountSetup.sol";

contract UpdateExecutionTest is AccountSetup {
    function _deployBoot() private returns (bytes[] memory updates, bytes memory approval) {
        Signer memory initial = _ecdsa(owner);
        issuer.create(_list(initial), 0);
        updates = _migration(implementation, _activate(initial));
        approval = _sig(OWNER_KEY, _bootHash(proxy, address(this), initial, 0, updates));
    }

    function _calls() private view returns (Call[] memory calls) {
        calls = new Call[](1);
        calls[0] = Call(address(marker), 0, abi.encodeCall(marker.mark, ()));
    }

    function _request(address route, bytes[] memory updates, Call[] memory calls) private view returns (bytes memory) {
        bytes32 digest = account.signedUpdateHash(route, updates, calls, DEADLINE);
        return abi.encode(calls, abi.encode(route, updates, abi.encodePacked(DEADLINE, _sig(OWNER_KEY, digest))));
    }

    function testOnePortableInterfaceAcrossDeploymentAndTwoMigrations() public {
        (bytes[] memory updates, bytes memory approval) = _deployBoot();
        IPortableAccount wallet = IPortableAccount(proxy);
        bytes32 nested = hex"01000000000078210002";
        assertTrue(wallet.supportsExecutionMode(OPDATA));
        assertFalse(wallet.supportsExecutionMode(BASIC));
        assertFalse(wallet.supportsExecutionMode(nested));
        assertFalse(wallet.supportsExecutionMode(OPDATA | bytes32(uint256(1))));
        wallet.execute(OPDATA, _bootData(address(this), updates, approval));
        assertEq(wallet.updateNonce(), 1);
        assertTrue(wallet.supportsExecutionMode(OPDATA));
        assertTrue(wallet.supportsExecutionMode(BASIC));
        assertFalse(wallet.supportsExecutionMode(nested));
        assertFalse(wallet.supportsExecutionMode(OPDATA | bytes32(uint256(1))));

        Signer[] memory next = _list(_ecdsa(other));
        bytes memory proof = _raw(OTHER_KEY, _proofDigest(account.authorityHash(), next, 0));
        updates = _updates(
            abi.encodeCall(IPortableAccount.setSigners, (next, _proofs(proof))),
            abi.encodeCall(IPortableAccount.migrate, (nextImplementation, ""))
        );
        bytes memory data = _request(address(this), updates, new Call[](0));
        wallet.execute(OPDATA, data);
        assertEq(wallet.updateNonce(), 3);
        assertEq(abi.encode(wallet.signers()), abi.encode(next));
        assertEq(_target(), nextImplementation);
    }

    function testBootloaderOnlyAcceptsSignedEmptyBatchWithoutValue() public {
        (bytes[] memory updates, bytes memory approval) = _deployBoot();
        bytes memory op = abi.encode(address(this), updates, approval);
        bytes memory data = abi.encode(new Call[](0), op);
        vm.expectRevert(Bootloader.InvalidCalls.selector);
        account.execute(BASIC, data);
        vm.expectRevert(Bootloader.InvalidCalls.selector);
        account.execute(hex"01000000000078210002", data);
        vm.expectRevert(Bootloader.InvalidCalls.selector);
        account.execute(OPDATA | bytes32(uint256(1)), data);
        vm.expectRevert(Bootloader.InvalidCalls.selector);
        account.execute{value: 1}(OPDATA, data);
        vm.expectRevert(Bootloader.InvalidCalls.selector);
        account.execute(OPDATA, abi.encode(_calls(), op));
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, abi.encode(new Call[](0)));
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, abi.encode(new Call[](0), bytes("")));
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.execute(OPDATA, _bootData(address(this), updates, ""));
        assertEq(_target(), address(core));
        assertEq(account.updateNonce(), 0);
        assertEq(marker.hits(), 0);
        account.execute(OPDATA, data);
        assertEq(_target(), implementation);
    }

    function testEthersTypedUpdateVectorAndCallOrdering() public {
        vm.chainId(31337);
        _direct();
        bytes[] memory changes =
            _updates(abi.encodeCall(IPortableAccount.setSigners, (_list(_ecdsa(owner)), _proofs(""))));
        Call[] memory calls = new Call[](2);
        calls[0] = Call(owner, 1, "");
        calls[1] = Call(owner, 2, hex"1234");
        bytes32 digest = account.signedUpdateHash(owner, changes, calls, DEADLINE);
        // Generated independently by ethers TypedDataEncoder in script/deployment-vectors.cjs.
        assertEq(digest, 0xe9127bf83b7357300078410d50aca21e760dc0c13294002cc0bcc67019562448);
        bytes memory op = abi.encode(owner, changes, abi.encodePacked(DEADLINE, _sig(OWNER_KEY, digest)));
        bytes memory data = abi.encode(calls, op);
        (calls[0], calls[1]) = (calls[1], calls[0]);
        vm.prank(owner);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, abi.encode(calls, op));
        uint256 before = owner.balance;
        vm.prank(owner);
        account.execute(OPDATA, data);
        assertEq(owner.balance, before + 3);
        assertEq(account.updateNonce(), 2);
    }

    function testBothImplementationsRequireCanonicalNestedEncoding() public {
        (bytes[] memory updates, bytes memory approval) = _deployBoot();
        _checkEncoding(address(this), updates, approval);
        account.execute(OPDATA, _bootData(address(this), updates, approval));
        updates = _updates(_install(_aa()));
        bytes memory auth = abi.encodePacked(DEADLINE, _sig(OWNER_KEY, _updateHash(account, updates, DEADLINE)));
        _checkEncoding(address(0), updates, auth);
        assertEq(account.updateNonce(), 1);
        account.execute(OPDATA, _bootData(address(0), updates, auth));
        assertEq(account.updateNonce(), 2);
    }

    function testAuthorizationChangesWithTheImplementation() public {
        (bytes[] memory updates, bytes memory approval) = _deployBoot();
        bytes memory bootData = _bootData(address(this), updates, approval);
        vm.expectRevert(Bootloader.InvalidSignature.selector);
        account.execute(OPDATA, _bootData(address(this), updates, abi.encodePacked(DEADLINE, approval)));
        account.execute(OPDATA, bootData);

        updates = _updates(_install(_aa()));
        bytes memory sig = _sig(OWNER_KEY, _updateHash(account, updates, DEADLINE));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _bootData(address(0), updates, new bytes(31)));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _bootData(address(0), updates, abi.encodePacked(DEADLINE)));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, _signedData(updates, DEADLINE, approval));
        assertEq(account.updateNonce(), 1);
        account.execute(OPDATA, _signedData(updates, DEADLINE, sig));
        assertEq(account.updateNonce(), 2);
    }

    function _checkEncoding(address route, bytes[] memory updates, bytes memory auth) private {
        bytes memory op = abi.encode(route, updates, auth);
        Call[] memory calls = new Call[](0);
        bytes memory data = abi.encode(calls, op);
        bytes memory encoded = abi.encodeCall(IERC7821.execute, (OPDATA, data));
        (bool ok,) = proxy.call(bytes.concat(encoded, hex"00"));
        assertFalse(ok);
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, bytes.concat(data, hex"00"));
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, abi.encode(calls, bytes.concat(op, hex"00")));
        // A gap before opData, with adjusted offset, still decodes to the same request.
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(
            OPDATA, bytes.concat(abi.encode(uint256(64), uint256(128), uint256(0), uint256(0), op.length), op)
        );
        // The inner authorization has padding because its ECDSA frame is 67 bytes.
        data[data.length - 1] = 0x01;
        vm.expectRevert(UpdateExecution.InvalidExecutionData.selector);
        account.execute(OPDATA, data);
    }

    function testSignedRotationThenBatchIsAtomicAndCannotReplay() public {
        _direct();
        bytes[] memory changes = _updates(_proven(other, OTHER_KEY));
        Call[] memory calls = new Call[](2);
        calls[0] = Call(address(marker), 0, abi.encodeCall(marker.mark, ()));
        calls[1] = Call(address(marker), 0, abi.encodeCall(marker.fail, ()));
        bytes memory data = _request(address(0), changes, calls);
        vm.expectRevert(Marker.Failed.selector);
        account.execute(OPDATA, data);
        assertEq(account.updateNonce(), 1);
        assertEq(account.authorityHash(), account.initialAuthority());
        assertEq(marker.hits(), 0);

        uint256 beforeBalance = other.balance;
        calls[1] = Call(other, 1 ether, "");
        data = _request(address(0), changes, calls);
        vm.prank(other);
        account.execute(OPDATA, data);
        assertEq(account.updateNonce(), 2);
        assertEq(account.signerHash(), keccak256(abi.encode(_list(_ecdsa(other)))));
        assertEq(marker.lastCaller(), proxy);
        assertEq(other.balance, beforeBalance + 1 ether);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, data);
        assertEq(marker.hits(), 1);
    }

    function testRelayApprovalBindsRouteDeadlineAndEveryApplicationField() public {
        _direct();
        bytes[] memory changes = _updates(_install(_aa()));
        Call[] memory calls = _calls();
        bytes memory approval = _sig(OWNER_KEY, account.signedUpdateHash(address(this), changes, calls, DEADLINE));
        bytes memory auth = abi.encodePacked(DEADLINE, approval);
        bytes memory op = abi.encode(address(this), changes, auth);
        bytes memory data = abi.encode(calls, op);
        vm.prank(other);
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute(OPDATA, data);
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, abi.encode(calls, abi.encode(address(0), changes, auth)));
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(
            OPDATA, abi.encode(calls, abi.encode(address(this), changes, abi.encodePacked(DEADLINE - 1, approval)))
        );
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, abi.encode(new Call[](0), op));
        calls[0].target = other;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, abi.encode(calls, op));
        calls[0].target = address(marker);
        calls[0].value = 1;
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, abi.encode(calls, op));
        calls[0].value = 0;
        calls[0].data = abi.encodeCall(marker.fail, ());
        vm.expectRevert(AccountUpdates.InvalidSignature.selector);
        account.execute(OPDATA, abi.encode(calls, op));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        account.execute{value: 1}(OPDATA, data);
        assertEq(marker.hits(), 0);
        assertEq(account.updateNonce(), 1);
        vm.warp(DEADLINE);
        account.execute(OPDATA, data);
        assertEq(account.executorFor(EP), module4337);
        assertEq(marker.hits(), 1);
    }

    function testUpdateRequiredAndMigrationAlwaysTerminal() public {
        _direct();
        Call[] memory calls = _calls();
        _rejectChanges(new bytes[](0), calls);
        _rejectChanges(_updates(_code(nextImplementation, "")), calls);
        _rejectChanges(_migration(nextImplementation, ""), calls);
        _rejectChanges(_updates(_proven(other, OTHER_KEY), _code(nextImplementation, "")), calls);
        _rejectChanges(_updates(_proven(other, OTHER_KEY), _migration(nextImplementation, "")[0]), calls);
        assertEq(account.updateNonce(), 1);
        assertEq(_target(), implementation);
        assertEq(marker.hits(), 0);
    }

    function _rejectChanges(bytes[] memory changes, Call[] memory calls) private {
        bytes memory data = _request(address(this), changes, calls);
        vm.expectRevert(AccountUpdates.InvalidUpdates.selector);
        account.execute(OPDATA, data);
    }

    function testSignedUserCannotUseApplicationBatchForSelfCalls() public {
        _direct();
        bytes[] memory changes = _updates(_install(_aa()));
        Call[] memory calls = _calls();
        calls[0] = Call(proxy, 0, _code(nextImplementation, ""));
        bytes memory data = _request(address(0), changes, calls);
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        account.execute(OPDATA, data);
        calls[0].target = address(0);
        data = _request(address(0), changes, calls);
        vm.expectRevert(BatchExecution.InvalidApplication.selector);
        account.execute(OPDATA, data);
        assertEq(account.updateNonce(), 1);
        assertEq(account.executorFor(EP), address(0));
        assertEq(_target(), implementation);
    }

    function testSignedApplicationRunsAfterUpdateAndCannotNestAnotherApproval() public {
        _direct();
        bytes[] memory changes = _updates(_install(_aa()));
        uint256 snapshot = vm.snapshotState();
        _signed(changes, OWNER_KEY);
        bytes memory nested = _request(address(this), _updates(_remove(module4337)), new Call[](0));
        assertTrue(vm.revertToState(snapshot));
        Call[] memory calls = _calls();
        calls[0] = Call(address(this), 0, abi.encodeCall(this.checkDuringBatch, (nested)));
        account.execute(OPDATA, _request(address(0), changes, calls));
        assertEq(account.updateNonce(), 2);
        account.execute(OPDATA, nested);
        assertEq(account.executorFor(EP), address(0));
        assertEq(account.updateNonce(), 3);
    }

    function checkDuringBatch(bytes calldata nested) external {
        require(msg.sender == proxy);
        assertEq(account.executorFor(EP), module4337);
        vm.expectRevert(ReentrancyGuardTransient.ReentrancyGuardReentrantCall.selector);
        account.execute(OPDATA, nested);
    }
}
