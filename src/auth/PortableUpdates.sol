// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ERC1967Utils} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import {RLP} from "../../lib/oz-bunker/contracts/utils/RLP.sol";
import {TrieProof} from "../../lib/oz-bunker/contracts/utils/cryptography/TrieProof.sol";
import {
    HOME_HEADERS,
    NAME_HASH,
    PORTABLE_DOMAIN_TYPEHASH,
    PORTABLE_UPDATE_TYPEHASH,
    SIGNER_STORAGE,
    VERSION_HASH
} from "../Constants.sol";
import {AccountAuth} from "./AccountAuth.sol";
import {Signer, SignerLib} from "./Signer.sol";

/// @dev Signed once, applied by anyone on the named chain, or on every chain when chainId is 0.
/// It applies only where portableState() equals replaces. An empty next list keeps the signers.
/// A zero implementation keeps the code.
struct PortableUpdate {
    uint256 chainId;
    bytes32 replaces;
    Signer[] next;
    address implementation;
    bytes initData;
}

interface IPortableSetup {
    /// @notice Whether a portable migration may run this initializer. App calls must stay local.
    function isPortableSetup(bytes4 selector) external view returns (bool);
}

/// @notice The newest home-chain block this chain can check. A zero hash means no home is reachable.
interface IHomeHeaders {
    function latestHomeBlock() external view returns (uint256 number, bytes32 blockHash);
}

/// @notice Two ways to bring the home account's signers to a chain where the account is new.
/// syncFromHome reads the home signer root with a storage proof. A signed update names its chain
/// and the state it replaces, so it applies once and in order. Local changes never advance portableNonce.
abstract contract PortableUpdates is AccountAuth {
    using RLP for bytes;

    uint256 private constant HEADER_STATE_ROOT = 3;
    uint256 private constant ACCOUNT_STORAGE_ROOT = 2;
    uint256 private constant SIGNER_ROOT_SLOT = uint256(SIGNER_STORAGE) + 3;

    error WrongChain();
    error StaleRoot();
    error NotPortableSetup();
    error NoPortableChange();
    error InvalidPortableSignature();
    error UnknownHomeBlock();
    error StaleHomeBlock();
    error SignerRootMismatch();

    event PortableUpdateApplied(uint256 indexed nonce, bytes32 indexed digest);
    event HomeSynced(uint256 indexed homeBlock, bytes32 indexed signerRoot);

    function portableNonce() public view returns (uint256) {
        return _layout().portableNonce;
    }

    function syncedHomeBlock() public view returns (uint256) {
        return _layout().syncedHomeBlock;
    }

    /// @dev Implementation, portable nonce and the ordered list. Equal states accept the same update.
    function portableState() public view returns (bytes32) {
        return keccak256(abi.encode(ERC1967Utils.getImplementation(), portableNonce(), _signers()));
    }

    function portableUpdateHash(PortableUpdate calldata update) public view returns (bytes32) {
        bytes32 domain = keccak256(abi.encode(PORTABLE_DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, address(this)));
        bytes32 message = keccak256(
            abi.encode(
                PORTABLE_UPDATE_TYPEHASH,
                update.chainId,
                update.replaces,
                update.next.length == 0 ? bytes32(0) : keccak256(abi.encode(update.next)),
                update.implementation,
                keccak256(update.initData)
            )
        );
        return keccak256(abi.encodePacked(hex"1901", domain, message));
    }

    /// @notice Adopt the signers this account holds on its home chain at the newest home block known here.
    /// A sync also advances portableNonce, so signed updates prepared before it no longer apply.
    /// @param header RLP block header whose hash IHomeHeaders reports as the latest home block.
    /// @param accountProof eth_getProof account proof for this address.
    /// @param rootProof eth_getProof storage proof for the signer root slot.
    /// @param homeSigners The ordered list whose hash is the proven root.
    function syncFromHome(
        bytes calldata header,
        bytes[] calldata accountProof,
        bytes[] calldata rootProof,
        Signer[] calldata homeSigners
    ) external {
        require(address(this) != SELF, InvalidImplementation());
        _beforePortableUpdate();
        (uint256 number, bytes32 blockHash) = IHomeHeaders(HOME_HEADERS).latestHomeBlock();
        require(blockHash != bytes32(0) && keccak256(header) == blockHash, UnknownHomeBlock());
        require(number > _layout().syncedHomeBlock, StaleHomeBlock());
        bytes32 root = _provenSignerRoot(header, accountProof, rootProof);
        require(root == keccak256(abi.encode(homeSigners)), SignerRootMismatch());
        SignerLib.check(homeSigners);
        _layout().syncedHomeBlock = number;
        ++_layout().portableNonce;
        _commitSigners(homeSigners);
        emit HomeSynced(number, root);
    }

    /// @param signatures One proof per current signer, as in SignerLib.validate.
    /// @param keyProofs One entry per next signer over the same digest. Retained pairs need an empty entry.
    function applyPortableUpdate(PortableUpdate calldata update, bytes calldata signatures, bytes[] calldata keyProofs)
        external
    {
        require(address(this) != SELF, InvalidImplementation());
        _beforePortableUpdate();
        require(update.chainId == 0 || update.chainId == block.chainid, WrongChain());
        require(update.replaces == portableState(), StaleRoot());
        require(update.next.length != 0 || update.implementation != address(0), NoPortableChange());
        Signer[] memory current = _signers();
        bytes32 digest = portableUpdateHash(update);
        require(SignerLib.validate(current, digest, signatures), InvalidPortableSignature());
        uint256 nonce = _layout().portableNonce++;
        if (update.next.length != 0) _acceptNext(current, update.next, digest, keyProofs);
        else require(keyProofs.length == 0, InvalidProofCount(0, keyProofs.length));
        if (update.implementation != address(0)) {
            bytes calldata initData = update.initData;
            require(
                initData.length == 0 || IPortableSetup(update.implementation).isPortableSetup(bytes4(initData)),
                NotPortableSetup()
            );
            _portableMigrate(update.implementation, initData);
        } else {
            require(update.initData.length == 0, NotPortableSetup());
        }
        emit PortableUpdateApplied(nonce, digest);
    }

    function _provenSignerRoot(bytes calldata header, bytes[] calldata accountProof, bytes[] calldata rootProof)
        private
        view
        returns (bytes32)
    {
        bytes32 stateRoot = RLP.readBytes32(header.decodeList()[HEADER_STATE_ROOT]);
        bytes memory account =
            TrieProof.traverse(stateRoot, _trieKey(bytes32(bytes20(address(this))), 20), accountProof);
        bytes32 storageRoot = RLP.readBytes32(account.decodeList()[ACCOUNT_STORAGE_ROOT]);
        bytes memory value = TrieProof.traverse(storageRoot, _trieKey(bytes32(SIGNER_ROOT_SLOT), 32), rootProof);
        return bytes32(value.decodeUint256());
    }

    function _trieKey(bytes32 word, uint256 length) private pure returns (bytes memory key) {
        bytes32 hashed;
        assembly ("memory-safe") {
            mstore(0x00, word)
            hashed := keccak256(0x00, length)
        }
        key = abi.encodePacked(hashed);
    }

    function _acceptNext(Signer[] memory current, Signer[] calldata next, bytes32 digest, bytes[] calldata proofs)
        private
    {
        SignerLib.check(next);
        require(proofs.length == next.length, InvalidProofCount(next.length, proofs.length));
        for (uint256 i; i < next.length; ++i) {
            if (_retained(current, next[i])) {
                require(proofs[i].length == 0, InvalidProof(i));
            } else {
                require(proofs[i].length != 0 && SignerLib.verify(next[i], digest, proofs[i]), InvalidProof(i));
            }
        }
        _commitSigners(next);
    }

    function _beforePortableUpdate() internal virtual {}

    function _portableMigrate(address next, bytes calldata initData) internal virtual;
}
