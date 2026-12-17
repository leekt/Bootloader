// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {LeanAccount} from "portable-lean/LeanAccount.sol";
import {UniversalAccountFactory} from "portable-lean/UniversalAccountFactory.sol";
import {IPortableAccountCore} from "portable-lean/interfaces/IPortableAccountCore.sol";
import {IVerifier} from "portable-lean/interfaces/IVerifier.sol";
import {EcdsaVerifier} from "portable-lean/verifiers/EcdsaVerifier.sol";
import {FrameCode as LeanFrameCode} from "portable-lean/libraries/FrameCode.sol";
import {SIGNER_STORAGE} from "../src/Constants.sol";
import {Call} from "../src/IPortableAccount.sol";
import {Signer} from "../src/auth/Signer.sol";
import {Bootloader} from "../src/Bootloader.sol";
import {BootloaderFactory} from "../src/BootloaderFactory.sol";
import {AccountUpdates} from "../src/examples/AccountUpdates.sol";
import {AccountModular} from "../src/examples/AccountModular.sol";

contract SetupRecorder {
    struct Seen {
        address caller;
        address implementation;
        bytes32 signerHash;
        uint256 nonce;
    }

    Seen[] private seen;

    function record(Seen calldata entry) external {
        seen.push(entry);
    }

    function count() external view returns (uint256) {
        return seen.length;
    }

    function at(uint256 index) external view returns (Seen memory) {
        return seen[index];
    }
}

contract SetupProbe {
    address private immutable SELF = address(this);
    SetupRecorder private immutable RECORDER;

    error Rejected();

    constructor(SetupRecorder recorder) {
        RECORDER = recorder;
    }

    function checkSigners(Signer[] calldata) external view returns (bytes32) {
        require(address(this) == SELF, Rejected());
        return SIGNER_STORAGE;
    }

    function observe() public {
        Signer[] storage current;
        uint256 nonce;
        assembly ("memory-safe") {
            current.slot := SIGNER_STORAGE
            nonce := sload(add(SIGNER_STORAGE, 1))
        }
        RECORDER.record(
            SetupRecorder.Seen(msg.sender, ERC1967Utils.getImplementation(), keccak256(abi.encode(current)), nonce)
        );
    }

    function observeThenRevert() external {
        observe();
        revert Rejected();
    }
}

contract InteropRoundTripTest is Test {
    uint256 constant OWNER_KEY = 0xa11ce;
    uint256 constant COSIGNER_KEY = 0xc0516;
    uint256 constant DEADLINE = type(uint48).max;
    bytes32 constant OPDATA = hex"01000000000078210001";

    EcdsaVerifier verifier;
    UniversalAccountFactory leanFactory;
    address lean;
    BootloaderFactory bootFactory;
    address modular;
    SetupRecorder recorder;
    SetupProbe probe;

    function setUp() public {
        bytes memory helperCode = LeanFrameCode.FRAME_HELPER;
        address helper;
        assembly ("memory-safe") {
            helper := create(0, add(helperCode, 32), mload(helperCode))
        }
        leanFactory = new UniversalAccountFactory(helper);
        lean = address(leanFactory.initialImplementation());
        verifier = new EcdsaVerifier();
        bootFactory = new BootloaderFactory();
        modular = address(new AccountModular());
        recorder = new SetupRecorder();
        probe = new SetupProbe(recorder);
    }

    function test_LeanSetupSeesOldImplementationAndConsumedNonce() public {
        address account = _leanAccount();
        _leanInstall(account, address(probe), abi.encodeCall(SetupProbe.observe, ()));

        _assertSeen(0, account, lean, 1);
        assertEq(_implementation(account), address(probe));
        assertEq(_nonce(account), 1);
    }

    function test_ModularSetupSeesNewImplementationAndConsumedNonce() public {
        address account = _modularAccount();
        _modularMigrate(account, address(probe), abi.encodeCall(SetupProbe.observe, ()));

        _assertSeen(0, account, address(probe), 2);
        assertEq(_implementation(account), address(probe));
        assertEq(_nonce(account), 2);
    }

    function test_LeanToModularActivationRevertsAndRollsBack() public {
        address account = _leanAccount();
        bytes memory setup = _activation();
        bytes memory signatures = _sign(LeanAccount(payable(account)).migrationHash(account, modular, setup, DEADLINE));

        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        LeanAccount(payable(account)).migrateSigned(modular, setup, DEADLINE, signatures);

        assertEq(_implementation(account), lean);
        assertEq(_nonce(account), 0);
        assertEq(_signerHash(account), _expectedSignerHash());

        _leanInstall(account, address(probe), abi.encodeCall(SetupProbe.observe, ()));
        _assertSeen(0, account, lean, 1);
    }

    function test_LeanSetupRevertRollsBack() public {
        address account = _leanAccount();
        bytes memory setup = abi.encodeCall(SetupProbe.observeThenRevert, ());
        bytes memory signatures =
            _sign(LeanAccount(payable(account)).migrationHash(account, address(probe), setup, DEADLINE));

        vm.expectRevert(SetupProbe.Rejected.selector);
        LeanAccount(payable(account)).migrateSigned(address(probe), setup, DEADLINE, signatures);

        assertEq(recorder.count(), 0);
        assertEq(_implementation(account), lean);
        assertEq(_nonce(account), 0);
        assertEq(_signerHash(account), _expectedSignerHash());
    }

    function test_LeanToModularWithoutSetupLocksAccount() public {
        address account = _leanAccount();
        vm.deal(account, 1 ether);
        _leanInstall(account, modular, "");

        AccountModular wallet = AccountModular(payable(account));
        assertEq(_implementation(account), modular);
        assertEq(_nonce(account), 1);
        assertEq(wallet.initialAuthority(), bytes32(0));

        bytes[] memory updates = _migration(lean, abi.encodeCall(IPortableAccountCore.updateNonce, ()));
        bytes memory approval = _sign(wallet.signedUpdateHash(address(0), updates, new Call[](0), DEADLINE));
        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        wallet.execute(OPDATA, _signedData(updates, approval));

        vm.expectRevert(AccountUpdates.Unauthorized.selector);
        wallet.activate(_expectedSignerHash(), new AccountModular.Transport[](0));

        assertEq(wallet.initialAuthority(), bytes32(0));
        assertEq(account.balance, 1 ether);
    }

    function test_ModularToLeanWithSetupKeepsSignersAndNonce() public {
        address account = _modularAccount();
        _modularMigrate(account, lean, abi.encodeCall(IPortableAccountCore.updateNonce, ()));

        assertEq(_implementation(account), lean);
        assertEq(LeanAccount(payable(account)).updateNonce(), 2);
        assertEq(keccak256(abi.encode(LeanAccount(payable(account)).signers())), _expectedSignerHash());
    }

    function test_ModularToLeanSetupRevertRollsBack() public {
        address account = _modularAccount();
        bytes32 authority = AccountModular(payable(account)).authorityHash();
        bytes[] memory updates = _migration(lean, abi.encodeCall(LeanAccount.initializeProxy, (_leanSigners(), 0)));
        bytes memory approval =
            _sign(AccountModular(payable(account)).signedUpdateHash(address(0), updates, new Call[](0), DEADLINE));

        vm.expectRevert(IPortableAccountCore.AlreadyInitialized.selector);
        AccountModular(payable(account)).execute(OPDATA, _signedData(updates, approval));

        assertEq(_implementation(account), modular);
        assertEq(_nonce(account), 1);
        assertEq(_signerHash(account), _expectedSignerHash());
        assertEq(AccountModular(payable(account)).authorityHash(), authority);
    }

    function test_ModularSetupRevertRollsBack() public {
        address account = _modularAccount();
        bytes[] memory updates = _migration(address(probe), abi.encodeCall(SetupProbe.observeThenRevert, ()));
        bytes memory approval =
            _sign(AccountModular(payable(account)).signedUpdateHash(address(0), updates, new Call[](0), DEADLINE));

        vm.expectRevert(SetupProbe.Rejected.selector);
        AccountModular(payable(account)).execute(OPDATA, _signedData(updates, approval));

        assertEq(recorder.count(), 0);
        assertEq(_implementation(account), modular);
        assertEq(_nonce(account), 1);
        assertEq(_signerHash(account), _expectedSignerHash());
    }

    function _assertSeen(uint256 index, address caller, address implementation, uint256 nonce) private view {
        SetupRecorder.Seen memory entry = recorder.at(index);
        assertEq(entry.caller, caller);
        assertEq(entry.implementation, implementation);
        assertEq(entry.signerHash, _expectedSignerHash());
        assertEq(entry.nonce, nonce);
    }

    function _leanSigners() private view returns (IPortableAccountCore.Signer[] memory list) {
        list = new IPortableAccountCore.Signer[](2);
        list[0] = IPortableAccountCore.Signer(IVerifier(address(verifier)), abi.encodePacked(vm.addr(OWNER_KEY)));
        list[1] = IPortableAccountCore.Signer(IVerifier(address(verifier)), abi.encodePacked(vm.addr(COSIGNER_KEY)));
    }

    function _bootSigners() private view returns (Signer[] memory list) {
        list = new Signer[](2);
        list[0] = Signer(IERC7913SignatureVerifier(address(verifier)), abi.encodePacked(vm.addr(OWNER_KEY)));
        list[1] = Signer(IERC7913SignatureVerifier(address(verifier)), abi.encodePacked(vm.addr(COSIGNER_KEY)));
    }

    function _expectedSignerHash() private view returns (bytes32) {
        return keccak256(abi.encode(_bootSigners()));
    }

    function _leanAccount() private returns (address account) {
        account = leanFactory.create(_leanSigners(), 0);
        assertEq(_implementation(account), lean);
        assertEq(_nonce(account), 0);
    }

    function _leanInstall(address account, address target, bytes memory setup) private {
        bytes32 digest = LeanAccount(payable(account)).migrationHash(account, target, setup, DEADLINE);
        LeanAccount(payable(account)).migrateSigned(target, setup, DEADLINE, _sign(digest));
    }

    function _modularAccount() private returns (address account) {
        Signer[] memory initial = _bootSigners();
        account = bootFactory.getAddress(initial, 0);
        bytes[] memory calls = new bytes[](1);
        calls[0] = abi.encodeCall(Bootloader.migrate, (modular, _activation()));
        bytes32 state = keccak256(abi.encode(address(bootFactory.bootloader()), uint256(0), initial));
        bytes32 message = keccak256(
            abi.encode(
                keccak256("Execute(bytes32 state,address route,bytes[] calls)"),
                state,
                address(this),
                keccak256(abi.encode(keccak256(calls[0])))
            )
        );
        assertEq(bootFactory.createAccount(initial, 0, calls, _sign(_typed(account, message))), account);
        assertEq(_implementation(account), modular);
        assertEq(_nonce(account), 1);
        assertTrue(AccountModular(payable(account)).initialAuthority() != bytes32(0));
    }

    function _modularMigrate(address account, address target, bytes memory setup) private {
        bytes[] memory updates = _migration(target, setup);
        bytes memory approval =
            _sign(AccountModular(payable(account)).signedUpdateHash(address(0), updates, new Call[](0), DEADLINE));
        AccountModular(payable(account)).execute(OPDATA, _signedData(updates, approval));
    }

    function _migration(address target, bytes memory setup) private pure returns (bytes[] memory updates) {
        updates = new bytes[](1);
        updates[0] = abi.encodeCall(AccountUpdates.migrate, (target, setup));
    }

    function _signedData(bytes[] memory updates, bytes memory signatures) private pure returns (bytes memory) {
        return abi.encode(new Call[](0), abi.encode(address(0), updates, abi.encodePacked(DEADLINE, signatures)));
    }

    function _activation() private view returns (bytes memory) {
        return abi.encodeCall(AccountModular.activate, (_expectedSignerHash(), new AccountModular.Transport[](0)));
    }

    function _typed(address account, bytes32 message) private view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                block.chainid,
                account
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function _sign(bytes32 digest) private pure returns (bytes memory) {
        return abi.encodePacked(_pack(OWNER_KEY, digest), _pack(COSIGNER_KEY, digest));
    }

    function _pack(uint256 key, bytes32 digest) private pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(uint16(65), r, s, v);
    }

    function _implementation(address account) private view returns (address) {
        return address(uint160(uint256(vm.load(account, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _nonce(address account) private view returns (uint256) {
        return uint256(vm.load(account, bytes32(uint256(SIGNER_STORAGE) + 1)));
    }

    function _signerHash(address account) private view returns (bytes32) {
        return keccak256(abi.encode(IPortableAccountCore(account).signers()));
    }
}
