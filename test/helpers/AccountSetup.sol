// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {EntryPoint} from "account-abstraction/core/EntryPoint.sol";
import {IEntryPoint} from "account-abstraction/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "account-abstraction/interfaces/PackedUserOperation.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {Execution} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {Signer} from "../../src/auth/Signer.sol";
import {Bootloader} from "../../src/Bootloader.sol";
import {Call} from "../../src/IPortableAccount.sol";
import {BootloaderFactory} from "../../src/BootloaderFactory.sol";
import {AccountUpdates} from "../../src/examples/AccountUpdates.sol";
import {FrameCode} from "../fixtures/FrameCode.sol";
import {AccountModular} from "../../src/examples/AccountModular.sol";
import {Transport4337} from "../../src/examples/transports/Transport4337.sol";
import {FrameClaims} from "../../src/examples/transports/frames/FrameClaims.sol";
import {TransportConfigs} from "../../src/examples/TransportConfigs.sol";
import {FactoryFrames} from "../../src/examples/transports/frames/FactoryFrames.sol";
import {FactoryAdapter, Factory4337} from "../../src/examples/transports/FactoryAdapters.sol";

contract Marker {
    uint256 public hits;
    address public lastCaller;

    error Failed();

    function mark() external {
        ++hits;
        lastCaller = msg.sender;
    }

    function exhaust() external pure {
        assembly ("memory-safe") { for {} 1 {} {} }
    }

    function fail() external pure {
        revert Failed();
    }
}

/// @dev Client encoders here intentionally construct the counterfactual typed hashes locally.
abstract contract AccountSetup is Test {
    address internal constant EP = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;
    address internal constant BUNDLER = address(0xb00001);
    address internal constant FRAME_CALLER = address(0xaa);
    uint256 internal constant OWNER_KEY = 0xa11ce;
    uint256 internal constant OTHER_KEY = 0xb0b;
    uint256 internal constant DEADLINE = type(uint48).max;
    bytes32 internal constant BASIC = bytes32(bytes1(0x01));
    bytes32 internal constant OPDATA = hex"01000000000078210001";
    EntryPoint internal ep;
    BootloaderFactory internal issuer;
    Bootloader internal core;
    IERC7913SignatureVerifier internal ecdsaVerifier;
    IERC7913SignatureVerifier internal sphincsVerifier;
    address internal implementation;
    address internal nextImplementation;
    address internal module4337;
    address internal moduleFrames;
    address internal module7710;
    FrameClaims internal claims;
    Factory4337 internal adapter4337;
    FactoryFrames internal adapterFrames;
    Marker internal marker;
    address internal owner;
    address internal other;
    address internal proxy;
    AccountModular internal account;

    function setUp() public virtual {
        _base();
        _setup4337();
        _setupFrames();
        _setup7710();
    }

    function _base() internal {
        vm.etch(
            CREATE2_FACTORY,
            hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
        );
        issuer = BootloaderFactory(_deploy("BootloaderFactory.sol:BootloaderFactory", ""));
        core = issuer.bootloader();
        bytes memory init = vm.getCode("AccountModular.sol:AccountModular");
        implementation = _deployCode(init);
        // Upgrade tests install the same account at a second address. Transport changes never need this.
        nextImplementation = _deployCode(init, bytes32(uint256(1)));
        ecdsaVerifier = IERC7913SignatureVerifier(_deploy("Verifiers.sol:Secp256k1Verifier", ""));
        sphincsVerifier = IERC7913SignatureVerifier(_deploy("Verifiers.sol:SphincsVerifier", ""));
        marker = new Marker();
        owner = vm.addr(OWNER_KEY);
        other = vm.addr(OTHER_KEY);
        proxy = issuer.getAddress(_list(_ecdsa(owner)), 0);
        account = AccountModular(payable(proxy));
        vm.deal(proxy, 5 ether);
    }

    function _setup4337() internal {
        module4337 = _deploy("Transport4337.sol:Transport4337", "");
        vm.setNonce(EP, 1);
        deployCodeTo("EntryPoint.sol:EntryPoint", EP);
        ep = EntryPoint(payable(EP));
        adapter4337 =
            Factory4337(_deploy("FactoryAdapters.sol:Factory4337", abi.encode(issuer, address(ep.senderCreator()))));
    }

    function _setup7710() internal {
        module7710 = _deploy("Transport7710.sol:Transport7710", "");
    }

    function _setupFrames() internal virtual {
        address helper = _deployCode(FrameCode.FRAME_HELPER);
        address proof = _deployCode(FrameCode.LEAN_SPHINCS_PROOF);
        claims = FrameClaims(
            _deploy("FrameClaims.sol:FrameClaims", abi.encode(helper, proof, ecdsaVerifier, sphincsVerifier))
        );
        moduleFrames = _deploy("TransportFrames.sol:TransportFrames", abi.encode(claims));
        adapterFrames = FactoryFrames(_deploy("FactoryFrames.sol:FactoryFrames", abi.encode(issuer)));
    }

    function _deploy(string memory artifact, bytes memory args) internal returns (address) {
        return _deployCode(bytes.concat(vm.getCode(artifact), args));
    }

    function _deployCode(bytes memory init) internal returns (address predicted) {
        return _deployCode(init, 0);
    }

    function _deployCode(bytes memory init, bytes32 salt) internal returns (address predicted) {
        predicted = vm.computeCreate2Address(salt, keccak256(init), CREATE2_FACTORY);
        (bool ok, bytes memory out) = CREATE2_FACTORY.call(bytes.concat(salt, init));
        assertTrue(ok && predicted.code.length != 0);
        assertEq(address(bytes20(out)), predicted);
    }

    function _ecdsa(address who) internal view returns (Signer memory) {
        return Signer(ecdsaVerifier, abi.encodePacked(who));
    }

    function _list(Signer memory credential) internal pure returns (Signer[] memory list) {
        list = new Signer[](1);
        list[0] = credential;
    }

    function _proofs(bytes memory raw) internal pure returns (bytes[] memory proofs) {
        proofs = new bytes[](1);
        proofs[0] = raw;
    }

    function _target() internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _typed(address sender, bytes32 message) internal view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Bootloader"),
                keccak256("1"),
                block.chainid,
                sender
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    function _raw(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _pack(bytes memory raw) internal pure returns (bytes memory) {
        return abi.encodePacked(uint16(raw.length), raw);
    }

    function _sig(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        return _pack(_raw(key, digest));
    }

    function _updates(bytes memory update) internal pure returns (bytes[] memory calls) {
        calls = new bytes[](1);
        calls[0] = update;
    }

    function _updates(bytes memory keys, bytes memory code) internal pure returns (bytes[] memory calls) {
        calls = new bytes[](2);
        (calls[0], calls[1]) = (keys, code);
    }

    function _single(uint256 epoch, bytes memory update) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountUpdates.executeUpdates, (epoch, _updates(update)));
    }

    function _pair(uint256 epoch, bytes memory keys, bytes memory code) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountUpdates.executeUpdates, (epoch, _updates(keys, code)));
    }

    function _bootData(address route, bytes[] memory updates, bytes memory signatures)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(new Execution[](0), abi.encode(route, updates, signatures));
    }

    function _signedData(bytes[] memory updates, uint256 deadline, bytes memory signatures)
        internal
        pure
        returns (bytes memory)
    {
        return _bootData(address(0), updates, abi.encodePacked(deadline, signatures));
    }

    function _updateHash(AccountModular wallet, bytes[] memory updates, uint256 deadline)
        internal
        view
        returns (bytes32)
    {
        return wallet.signedUpdateHash(address(0), updates, new Call[](0), deadline);
    }

    function _keys(Signer memory next) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountUpdates.updateSigners, (_list(next), _proofs("")));
    }

    function _proofDigest(bytes32 state, Signer memory next) internal view returns (bytes32) {
        return _proofDigest(state, _list(next), 0);
    }

    function _proofDigest(bytes32 state, Signer[] memory next, uint256 index) internal view returns (bytes32) {
        return _typed(
            proxy,
            keccak256(
                abi.encode(
                    keccak256("AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)"),
                    state,
                    keccak256(abi.encode(next)),
                    index
                )
            )
        );
    }

    function _proven(address who, uint256 key) internal view returns (bytes memory) {
        return _provenAt(who, key, account.authorityHash());
    }

    function _provenAt(address who, uint256 key, bytes32 state) internal view returns (bytes memory) {
        Signer memory next = _ecdsa(who);
        bytes[] memory proofs = new bytes[](1);
        proofs[0] = _raw(key, _proofDigest(state, next));
        return abi.encodeCall(AccountUpdates.updateSigners, (_list(next), proofs));
    }

    function _code(address target, bytes memory init) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountUpdates.updateImplementation, (target, init));
    }

    function _activate(Signer memory installed) internal pure returns (bytes memory) {
        return abi.encodeCall(
            AccountModular.activate, (keccak256(abi.encode(_list(installed))), new AccountModular.Transport[](0))
        );
    }

    function _migration(address target, bytes memory initData) internal pure returns (bytes[] memory calls) {
        calls = new bytes[](1);
        calls[0] = abi.encodeCall(Bootloader.migrate, (target, initData));
    }

    function _bootHash(address sender, address route, Signer memory active, uint256 nonce, bytes[] memory calls)
        internal
        view
        returns (bytes32)
    {
        return _bootHash(sender, route, _list(active), nonce, calls);
    }

    function _bootHash(address sender, address route, Signer[] memory active, uint256 nonce, bytes[] memory calls)
        internal
        view
        returns (bytes32)
    {
        bytes32 state = keccak256(abi.encode(address(core), nonce, active));
        bytes memory hashes;
        for (uint256 i; i < calls.length; ++i) {
            hashes = bytes.concat(hashes, keccak256(calls[i]));
        }
        return _typed(
            sender,
            keccak256(
                abi.encode(
                    keccak256("Execute(bytes32 state,address route,bytes[] calls)"), state, route, keccak256(hashes)
                )
            )
        );
    }

    function _installationHash(address route, Signer memory initial, address target, bytes memory initData)
        internal
        view
        returns (bytes32)
    {
        return _bootHash(issuer.getAddress(_list(initial), 0), route, initial, 0, _migration(target, initData));
    }

    function _approval(address route, address target, bytes memory initData) internal view returns (bytes memory) {
        return _sig(OWNER_KEY, _installationHash(route, _ecdsa(owner), target, initData));
    }

    function _aa() internal view returns (AccountModular.Transport memory) {
        return TransportConfigs.erc4337(module4337);
    }

    function _frames() internal view returns (AccountModular.Transport memory) {
        return TransportConfigs.frames(moduleFrames);
    }

    function _install(AccountModular.Transport memory config) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountModular.installTransport, config);
    }

    function _remove(address module) internal pure returns (bytes memory) {
        return abi.encodeCall(AccountModular.removeTransport, module);
    }

    function _manage(bytes memory change) internal {
        _signed(_updates(change), OWNER_KEY);
    }

    function _setup(AccountModular.Transport[] memory configs) internal view returns (bytes memory) {
        return abi.encodeCall(AccountModular.activate, (keccak256(abi.encode(_list(_ecdsa(owner)))), configs));
    }

    function _installInitial(AccountModular.Transport[] memory configs) internal {
        _create(_setup(configs));
    }

    function _one(AccountModular.Transport memory config)
        internal
        pure
        returns (AccountModular.Transport[] memory configs)
    {
        configs = new AccountModular.Transport[](1);
        configs[0] = config;
    }

    function _direct() internal {
        _create(_activate(_ecdsa(owner)));
    }

    function _direct(AccountModular.Transport memory config) internal {
        _installInitial(_one(config));
    }

    function _direct(AccountModular.Transport memory first, AccountModular.Transport memory second) internal {
        AccountModular.Transport[] memory configs = new AccountModular.Transport[](2);
        configs[0] = first;
        configs[1] = second;
        _installInitial(configs);
    }

    function _create(bytes memory initData) private {
        bytes memory approval = _approval(address(this), implementation, initData);
        assertEq(
            issuer.createAndMigrateWithSig(_list(_ecdsa(owner)), 0, _migration(implementation, initData), approval),
            proxy
        );
        assertEq(_target(), implementation);
        assertEq(account.initialAuthority(), account.authorityHash());
    }

    function _signed(bytes[] memory updates, uint256 key) internal {
        bytes memory approval = _sig(key, _updateHash(account, updates, DEADLINE));
        account.execute(OPDATA, _signedData(updates, DEADLINE, approval));
    }

    function _app(bytes memory payload) internal view returns (bytes memory) {
        Execution[] memory calls = new Execution[](1);
        calls[0] = Execution(address(marker), 0, payload);
        return abi.encodeCall(IERC7821.execute, (BASIC, abi.encode(calls)));
    }

    function _mark() internal view returns (bytes memory) {
        return _app(abi.encodeCall(marker.mark, ()));
    }

    function _op(address sender, bytes memory initCode, bytes memory app)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op.sender = sender;
        op.nonce = ep.getNonce(sender, 0);
        op.initCode = initCode;
        op.callData = app;
        op.accountGasLimits = bytes32((uint256(initCode.length == 0 ? 480_000 : 1_200_000) << 128) | 180_000);
        op.preVerificationGas = 60_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | 2 gwei);
    }

    function _executionHash(PackedUserOperation memory op, bytes32 state) internal view returns (bytes32) {
        return _typed(
            op.sender,
            keccak256(abi.encode(keccak256("Execution(bytes32 state,bytes32 userOpHash)"), state, ep.getUserOpHash(op)))
        );
    }

    function _firstOp() internal view returns (PackedUserOperation memory op) {
        Signer memory initial = _ecdsa(owner);
        bytes memory setup = _setup(_one(_aa()));
        // The installation signature goes into initCode BEFORE the UserOp hash exists.
        bytes memory approval = _approval(address(adapter4337), implementation, setup);
        bytes memory initCode = abi.encodePacked(
            address(adapter4337),
            abi.encodeCall(
                FactoryAdapter.createAndMigrateWithSig, (_list(initial), 0, _migration(implementation, setup), approval)
            )
        );
        op = _op(proxy, initCode, _mark());
        bytes32 state = keccak256(abi.encode(implementation, uint256(1), _list(initial)));
        op.signature = _sig(OWNER_KEY, _executionHash(op, state));
    }

    function _ordinary() internal view returns (PackedUserOperation memory op) {
        op = _op(proxy, "", _mark());
        op.signature = _sig(OWNER_KEY, _executionHash(op, account.authorityHash()));
    }

    function _authorize(PackedUserOperation memory op, bytes memory change, uint256 key) internal view {
        bytes32 digest = Transport4337(proxy).validationUpdateHash(ep.getUserOpHash(op), change);
        op.signature = abi.encodePacked(bytes4("BL01"), uint32(change.length), change, _sig(key, digest));
    }

    function _update(bytes memory change, bytes memory app, uint256 key)
        internal
        view
        returns (PackedUserOperation memory op)
    {
        op = _op(proxy, "", app);
        _authorize(op, change, key);
    }

    function _handle(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.prank(BUNDLER, BUNDLER);
        ep.handleOps(ops, payable(BUNDLER));
    }

    function _bundle(PackedUserOperation memory a, PackedUserOperation memory b) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](2);
        (ops[0], ops[1]) = (a, b);
        vm.prank(BUNDLER, BUNDLER);
        ep.handleOps(ops, payable(BUNDLER));
    }

    function _receipt(PackedUserOperation memory op, bool expected) internal returns (uint256 used) {
        vm.recordLogs();
        _handle(op);
        return _readEvent(op, expected);
    }

    function _readEvent(PackedUserOperation memory op, bool expected) internal view returns (uint256 used) {
        Vm.Log[] memory items = vm.getRecordedLogs();
        bytes32 hash = ep.getUserOpHash(op);
        uint256 seen;
        for (uint256 i; i < items.length; ++i) {
            Vm.Log memory item = items[i];
            if (item.emitter != EP || item.topics[0] != IEntryPoint.UserOperationEvent.selector) continue;
            assertEq(item.topics[1], hash);
            assertEq(address(uint160(uint256(item.topics[2]))), op.sender);
            (uint256 nonce, bool success,, uint256 actualGasUsed) =
                abi.decode(item.data, (uint256, bool, uint256, uint256));
            assertEq(nonce, op.nonce);
            assertEq(success, expected);
            used = actualGasUsed;
            ++seen;
        }
        assertEq(seen, 1);
        assertEq(ep.getNonce(op.sender, 0), op.nonce + 1);
    }
}
