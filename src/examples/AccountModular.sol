// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Address} from "@openzeppelin/contracts/utils/Address.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {TransientSlot} from "@openzeppelin/contracts/utils/TransientSlot.sol";
import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {IERC7821} from "@openzeppelin/contracts/interfaces/draft-IERC7821.sol";
import {BATCH_OPDATA_MODE} from "../Constants.sol";
import {Call, UpdateExecution} from "../IPortableAccount.sol";
import {Signer, SignerLib} from "../auth/Signer.sol";
import {
    ATOMIC_BATCH_MODE,
    CALL_TYPEHASH,
    SIGNED_UPDATE_TYPEHASH,
    PENDING_CALLER_SLOT,
    PENDING_EXECUTION_SLOT,
    TRANSPORTS_SLOT
} from "./ExampleConstants.sol";
import {BatchExecution} from "./BatchExecution.sol";
import {AccountUpdates} from "./AccountUpdates.sol";

/// @notice Runtime routing for trusted transport code. Modules run by delegatecall with full proxy privileges.
contract AccountModular is AccountUpdates, BatchExecution, IERC7821, ReentrancyGuardTransient {
    using TransientSlot for bytes32;
    using TransientSlot for TransientSlot.Bytes32Slot;
    using TransientSlot for TransientSlot.AddressSlot;

    /// @dev The executor is the module's trusted external caller, or zero for a selector-only module.
    struct Transport {
        address module;
        bytes4[] selectors;
        address executor;
    }

    struct ModuleRoutes {
        bytes4[] selectors;
        address executor;
    }

    /// @custom:storage-location erc7201:bootloader.storage.Transports
    struct Routes {
        mapping(address => ModuleRoutes) installed;
        mapping(bytes4 => address) selector;
        mapping(address => address) executor;
    }

    error InvalidTransport();
    error SelectorUnavailable(bytes4 selector);
    error ExecutorUnavailable(address caller);
    error PendingExecution();

    event TransportInstalled(address indexed module, bytes4[] selectors, address indexed executor);
    event TransportRemoved(address indexed module);
    event TransportExecutorChanged(address indexed module, address indexed previous, address indexed current);

    /// @notice Migration has already installed the effective signer list and advanced the shared nonce.
    function activate(bytes32 expectedSigner, Transport[] calldata initial) external {
        require(_activation().value == 0, AlreadyInitialized());
        require(msg.sender == address(this) && ERC1967Utils.getImplementation() == SELF, Unauthorized());
        require(updateNonce() != 0 && expectedSigner == signerHash(), InvalidSetup());
        for (uint256 i; i < initial.length; ++i) {
            _install(initial[i]);
        }
        _activation().value = authorityHash();
    }

    function isPortableSetup(bytes4 selector) external pure returns (bool) {
        return selector == this.activate.selector;
    }

    function initialAuthority() external view returns (bytes32) {
        return _activation().value;
    }

    function implementation() external view returns (address) {
        return ERC1967Utils.getImplementation();
    }

    function supportsExecutionMode(bytes32 mode) public pure returns (bool) {
        return mode == ATOMIC_BATCH_MODE || mode == BATCH_OPDATA_MODE;
    }

    function _routes() private pure returns (Routes storage routes) {
        assembly ("memory-safe") { routes.slot := TRANSPORTS_SLOT }
    }

    function _hasRoutes(ModuleRoutes storage config) private view returns (bool) {
        return config.selectors.length != 0 || config.executor != address(0);
    }

    function transport(address module) external view returns (Transport memory) {
        ModuleRoutes storage config = _routes().installed[module];
        return Transport(_hasRoutes(config) ? module : address(0), config.selectors, config.executor);
    }

    function transportFor(bytes4 selector) external view returns (address) {
        return _routes().selector[selector];
    }

    function executorFor(address caller) external view returns (address) {
        return _routes().executor[caller];
    }

    /// @notice Read the configured caller without copying the module's selectors.
    function transportExecutor(address module) external view returns (address) {
        return _routes().installed[module].executor;
    }

    function _standaloneUpdate(bytes4 selector) internal pure override returns (bool) {
        return selector == this.installTransport.selector || selector == this.removeTransport.selector
            || selector == this.setTransportExecutor.selector || super._standaloneUpdate(selector);
    }

    function installTransport(Transport calldata config) external onlySelf {
        require(keccak256(msg.data) == keccak256(abi.encodeCall(this.installTransport, config)), InvalidUpdates());
        _install(config);
        ++_layout().updateNonce;
    }

    function _install(Transport calldata config) private {
        Routes storage routes = _routes();
        address module = config.module;
        ModuleRoutes storage installed = routes.installed[module];
        require(
            module != address(this) && module != SELF && module.code.length != 0 && !_hasRoutes(installed)
                && (config.selectors.length != 0 || config.executor != address(0)),
            InvalidTransport()
        );
        for (uint256 i; i < config.selectors.length; ++i) {
            bytes4 selector = config.selectors[i];
            require(!_reserved(selector) && routes.selector[selector] == address(0), SelectorUnavailable(selector));
            routes.selector[selector] = module;
        }
        installed.selectors = config.selectors;
        if (config.executor != address(0)) _bindExecutor(routes, module, config.executor);
        emit TransportInstalled(module, config.selectors, config.executor);
    }

    function _bindExecutor(Routes storage routes, address module, address executor) private {
        require(executor != address(this) && routes.executor[executor] == address(0), ExecutorUnavailable(executor));
        routes.executor[executor] = module;
        routes.installed[module].executor = executor;
    }

    /// @notice Replace a transport's trusted contract, or clear it without removing its selectors.
    function setTransportExecutor(address module, address executor) external onlySelf {
        require(msg.data.length == 68, InvalidUpdates());
        Routes storage routes = _routes();
        ModuleRoutes storage installed = routes.installed[module];
        address previous = installed.executor;
        require(_hasRoutes(installed) && previous != executor, InvalidTransport());
        if (previous != address(0)) delete routes.executor[previous];
        if (executor == address(0)) {
            // An executor-only module must be removed instead of leaving an empty registration.
            require(installed.selectors.length != 0, InvalidTransport());
            delete installed.executor;
        } else {
            require(module.code.length != 0 && executor.code.length != 0 && executor != module, InvalidTransport());
            _bindExecutor(routes, module, executor);
        }
        ++_layout().updateNonce;
        emit TransportExecutorChanged(module, previous, executor);
    }

    /// @notice Remove using stored metadata, even if the module disappeared or its code changed.
    function removeTransport(address module) external onlySelf {
        Routes storage routes = _routes();
        ModuleRoutes storage config = routes.installed[module];
        require(msg.data.length == 36 && _hasRoutes(config), InvalidTransport());
        for (uint256 i; i < config.selectors.length; ++i) {
            delete routes.selector[config.selectors[i]];
        }
        if (config.executor != address(0)) delete routes.executor[config.executor];
        delete routes.installed[module];
        ++_layout().updateNonce;
        emit TransportRemoved(module);
    }

    function _idle() internal view override nonReentrantView {
        require(_activation().value != 0, Unauthorized());
        require(PENDING_EXECUTION_SLOT.asBytes32().tload() == 0, PendingExecution());
    }

    /// @notice Approve the ordered updates and any application calls as one expiring request.
    /// @param route The named relayer, or zero to allow any relayer.
    function signedUpdateHash(address route, bytes[] calldata updates, Call[] calldata calls, uint256 deadline)
        external
        view
        returns (bytes32)
    {
        return _signedUpdateHash(authorityHash(), route, updates, calls, deadline);
    }

    function _signedUpdateHash(
        bytes32 state,
        address route,
        bytes[] calldata updates,
        Call[] calldata calls,
        uint256 deadline
    ) private view returns (bytes32) {
        bytes32[] memory changes = new bytes32[](updates.length);
        for (uint256 i; i < updates.length; ++i) {
            changes[i] = keccak256(updates[i]);
        }
        bytes32[] memory actions = new bytes32[](calls.length);
        for (uint256 i; i < calls.length; ++i) {
            Call calldata item = calls[i];
            actions[i] = keccak256(abi.encode(CALL_TYPEHASH, item.target, item.value, keccak256(item.data)));
        }
        return _typed(
            keccak256(
                abi.encode(
                    SIGNED_UPDATE_TYPEHASH,
                    state,
                    route,
                    keccak256(abi.encodePacked(changes)),
                    keccak256(abi.encodePacked(actions)),
                    deadline
                )
            )
        );
    }

    /// @dev Signed updates are native even with no transports. Ordinary batches keep the caller's route.
    function execute(bytes32 mode, bytes calldata executionData) external payable {
        if (mode == BATCH_OPDATA_MODE) {
            require(msg.value == 0, Unauthorized());
            // Only a self-call may omit opData and use the single-argument abi.encode(calls) form.
            if (msg.sender != address(this) || bytes32(executionData) != bytes32(uint256(32))) {
                _idle();
                _executeSigned(executionData);
                return;
            }
        }
        require(_activation().value != 0 && !_reentrancyGuardEntered(), Unauthorized());
        if (PENDING_EXECUTION_SLOT.asBytes32().tload() != 0) {
            require(msg.sender == PENDING_CALLER_SLOT.asAddress().tload(), PendingExecution());
        }
        if (msg.sender == address(this)) {
            require(supportsExecutionMode(mode), InvalidApplication());
            _run(_checkedBatch(msg.data, this.execute.selector, mode), false);
            return;
        }
        address module = _routes().executor[msg.sender];
        require(module != address(0), Unauthorized());
        _dispatch(module);
    }

    /// @dev The authorization is uint256(deadline) || framed signatures. Every request must update
    /// the account so that the authority hash changes before any application code runs.
    function _executeSigned(bytes calldata executionData) private {
        require(ERC1967Utils.getImplementation() == SELF, Unauthorized());
        (Call[] calldata calls, UpdateExecution.OpData calldata op) = UpdateExecution.decode(executionData);
        require(op.route == address(0) || op.route == msg.sender, Unauthorized());
        bytes calldata auth = op.authorization;
        require(auth.length >= 32, InvalidSignature());
        uint256 deadline = uint256(bytes32(auth[:32]));
        require(block.timestamp <= deadline, Expired());
        Signer[] memory current = _signers();
        bytes32 digest = _signedUpdateHash(_authorityHash(current), op.route, op.updates, calls, deadline);
        require(SignerLib.validate(current, digest, auth[32:]), InvalidSignature());
        Call[] memory batch = calls;
        _checkTargets(batch);
        _runUpdates(op.updates, batch.length == 0);
        if (batch.length != 0) _runSignedBatch(batch);
    }

    function _runSignedBatch(Call[] memory calls) private nonReentrant {
        _run(calls, false);
    }

    fallback(bytes calldata) external payable returns (bytes memory result) {
        _idle();
        Routes storage routes = _routes();
        address module = routes.selector[msg.sig];
        require(module != address(0), SelectorUnavailable(msg.sig));
        result = _dispatch(module);
        // A validation-time change must leave an executor for the very same pending operation.
        if (PENDING_EXECUTION_SLOT.asBytes32().tload() != 0 && ERC1967Utils.getImplementation() == SELF) {
            require(routes.executor[msg.sender] == module && routes.selector[msg.sig] == module, InvalidTransport());
        }
    }

    function _dispatch(address module) private returns (bytes memory) {
        // The selector and executor maps only point at installed modules.
        require(module.code.length != 0, InvalidTransport());
        return Address.functionDelegateCall(module, msg.data);
    }

    /// @dev Solidity handles these selectors before fallback. Reject misleading registrations.
    function _reserved(bytes4 s) private pure returns (bool) {
        return s == 0 || s == this.supportsInterface.selector || s == this.execute.selector
            || s == this.supportsExecutionMode.selector || s == this.activate.selector
            || s == this.initialAuthority.selector || s == this.implementation.selector
            || s == this.installTransport.selector || s == this.removeTransport.selector || s == this.transport.selector
            || s == this.setTransportExecutor.selector || s == this.transportExecutor.selector
            || s == this.transportFor.selector || s == this.executorFor.selector || s == this.executeUpdates.selector
            || s == this.setSigners.selector || s == this.updateImplementation.selector
            || s == this.updateSigners.selector || s == this.migrate.selector || s == this.signers.selector
            || s == this.checkSigners.selector || s == this.signerHash.selector || s == this.authorityHash.selector
            || s == this.updateNonce.selector || s == this.keyProofHash.selector || s == this.signedUpdateHash.selector
            || s == this.proxiableUUID.selector || s == this.isPortableSetup.selector
            || s == this.applyPortableUpdate.selector || s == this.portableNonce.selector
            || s == this.portableState.selector || s == this.portableUpdateHash.selector
            || s == this.signerRoot.selector || s == this.syncFromHome.selector || s == this.syncedHomeBlock.selector;
    }
}
