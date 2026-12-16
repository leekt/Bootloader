// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {HOME_HEADERS, SIGNER_STORAGE} from "../src/Constants.sol";
import {AccountAuth} from "../src/auth/AccountAuth.sol";
import {Signer} from "../src/auth/Signer.sol";
import {PortableUpdate, PortableUpdates} from "../src/auth/PortableUpdates.sol";
import {HomeHeaders} from "../src/examples/HomeHeaders.sol";
import {AccountSetup} from "./helpers/AccountSetup.sol";

contract MockL1Block {
    uint64 public number;
    bytes32 public hash;

    function set(uint64 nextNumber, bytes32 nextHash) external {
        number = nextNumber;
        hash = nextHash;
    }
}

abstract contract HomeSyncSetup is AccountSetup {
    address internal constant OP_L1_BLOCK = 0x4200000000000000000000000000000000000015;
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant FRESH = 8453;
    uint256 internal constant SECOND_KEY = 0xc0de;
    address internal constant RELAYER = address(0x5e1a7);

    struct HomeBlock {
        uint64 number;
        bytes32 hash;
        bytes header;
        bytes[] accountProof;
        bytes[] storageProof;
        bytes32 root;
    }

    string internal fixture;

    function setUp() public override {
        _base();
        _setup7710();
        fixture = vm.readFile("test/fixtures/home-proofs.json");
        if (CREATE2_DEPLOYER.code.length == 0) {
            vm.etch(
                CREATE2_DEPLOYER,
                hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3"
            );
        }
        (bool ok,) = CREATE2_DEPLOYER.call(bytes.concat(bytes32(0), type(HomeHeaders).creationCode));
        require(ok);
        vm.etch(OP_L1_BLOCK, address(new MockL1Block()).code);
        vm.chainId(FRESH);
    }

    function _block(uint256 index) internal view returns (HomeBlock memory home) {
        string memory at = string.concat(".blocks[", vm.toString(index), "]");
        home.number = uint64(vm.parseJsonUint(fixture, string.concat(at, ".number")));
        home.hash = vm.parseJsonBytes32(fixture, string.concat(at, ".hash"));
        home.header = vm.parseJsonBytes(fixture, string.concat(at, ".header"));
        home.accountProof = vm.parseJsonBytesArray(fixture, string.concat(at, ".accountProof"));
        home.storageProof = vm.parseJsonBytesArray(fixture, string.concat(at, ".storageProof"));
        home.root = vm.parseJsonBytes32(fixture, string.concat(at, ".root"));
    }

    function _homeSigners(uint256 index) internal view returns (Signer[] memory list) {
        if (index == 0) return _list(_ecdsa(other));
        list = new Signer[](2);
        list[0] = _ecdsa(other);
        list[1] = _ecdsa(vm.addr(SECOND_KEY));
    }

    function _latest(HomeBlock memory home) internal {
        MockL1Block(OP_L1_BLOCK).set(home.number, home.hash);
    }

    function _sync(HomeBlock memory home, Signer[] memory homeSigners) internal {
        vm.prank(RELAYER);
        PortableUpdates(proxy).syncFromHome(home.header, home.accountProof, home.storageProof, homeSigners);
    }
}

contract HomeSyncTest is HomeSyncSetup {
    function testFixtureProvesThisAccountsSignerRootSlot() public view {
        assertEq(vm.parseJsonAddress(fixture, ".account"), proxy);
        assertEq(vm.parseJsonBytes32(fixture, ".slot"), bytes32(uint256(SIGNER_STORAGE) + 3));
        assertEq(_block(0).root, keccak256(abi.encode(_homeSigners(0))));
        assertEq(_block(1).root, keccak256(abi.encode(_homeSigners(1))));
        assertEq(keccak256(_block(0).header), _block(0).hash);
    }

    function testHomeHeadersHasOneAddressEverywhere() public view {
        assertEq(HOME_HEADERS.code, type(HomeHeaders).runtimeCode);
    }

    function testHomeRotationWritesTheRootThatSyncReads() public {
        vm.chainId(1);
        _direct();
        assertEq(account.signerRoot(), keccak256(abi.encode(_list(_ecdsa(owner)))));
        _signed(_updates(_proven(other, OTHER_KEY)), OWNER_KEY);
        assertEq(vm.load(proxy, bytes32(uint256(SIGNER_STORAGE) + 3)), _block(0).root);
    }

    function testFreshChainAdoptsHomeSigners() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        HomeBlock memory home = _block(0);
        _latest(home);
        _sync(home, _homeSigners(0));
        assertEq(abi.encode(account.signers()), abi.encode(_homeSigners(0)));
        assertEq(account.signerRoot(), home.root);
        assertEq(account.syncedHomeBlock(), home.number);
        assertEq(account.portableNonce(), 1);
    }

    function testInstalledWalletSyncsToo() public {
        _direct();
        HomeBlock memory home = _block(0);
        _latest(home);
        _sync(home, _homeSigners(0));
        assertEq(abi.encode(account.signers()), abi.encode(_homeSigners(0)));
    }

    function testSyncLocksOutALeakedInitialKey() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        bytes32 genesis = PortableUpdates(proxy).portableState();
        Signer[] memory thief = _list(_ecdsa(vm.addr(0xbad)));
        PortableUpdate memory theft = PortableUpdate(FRESH, genesis, thief, address(0), "");
        bytes32 digest = PortableUpdates(proxy).portableUpdateHash(theft);
        PortableUpdates(proxy).applyPortableUpdate(theft, _sig(OWNER_KEY, digest), _proofs(_raw(0xbad, digest)));
        assertEq(abi.encode(account.signers()), abi.encode(thief));

        HomeBlock memory home = _block(0);
        _latest(home);
        _sync(home, _homeSigners(0));
        assertEq(abi.encode(account.signers()), abi.encode(_homeSigners(0)));
    }

    function testSyncVoidsSignedUpdatesPreparedBeforeIt() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        bytes32 genesis = PortableUpdates(proxy).portableState();
        PortableUpdate memory pending = PortableUpdate(0, genesis, _list(_ecdsa(owner)), address(0), "");
        HomeBlock memory home = _block(0);
        _latest(home);
        _sync(home, _homeSigners(0));
        vm.expectRevert(PortableUpdates.StaleRoot.selector);
        PortableUpdates(proxy).applyPortableUpdate(pending, "", new bytes[](1));
    }

    function testNewerHomeBlockWinsAndOlderOrSameIsRejected() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        HomeBlock memory older = _block(0);
        HomeBlock memory newer = _block(1);
        _latest(older);
        _sync(older, _homeSigners(0));
        vm.expectRevert(PortableUpdates.StaleHomeBlock.selector);
        _sync(older, _homeSigners(0));
        _latest(newer);
        _sync(newer, _homeSigners(1));
        assertEq(abi.encode(account.signers()), abi.encode(_homeSigners(1)));
        _latest(older);
        vm.expectRevert(PortableUpdates.StaleHomeBlock.selector);
        _sync(older, _homeSigners(0));
    }

    function testHeaderMustBeTheLatestKnownHomeBlock() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        _latest(_block(1));
        vm.expectRevert(PortableUpdates.UnknownHomeBlock.selector);
        _sync(_block(0), _homeSigners(0));
    }

    function testChainWithoutAHomeSourceCannotSync() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        vm.etch(OP_L1_BLOCK, "");
        vm.expectRevert(PortableUpdates.UnknownHomeBlock.selector);
        _sync(_block(0), _homeSigners(0));
    }

    function testSignersMustHashToTheProvenRoot() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        _latest(_block(0));
        vm.expectRevert(PortableUpdates.SignerRootMismatch.selector);
        _sync(_block(0), _list(_ecdsa(owner)));
        vm.expectRevert(PortableUpdates.SignerRootMismatch.selector);
        _sync(_block(0), _homeSigners(1));
    }

    function testTamperedProofsRevert() public {
        issuer.create(_list(_ecdsa(owner)), 0);
        HomeBlock memory home = _block(0);
        _latest(home);
        bytes[] memory accountProof = home.accountProof;
        bytes memory leaf = accountProof[accountProof.length - 1];
        leaf[leaf.length - 1] ^= 0x01;
        vm.expectRevert();
        _sync(home, _homeSigners(0));

        home = _block(0);
        bytes memory slotLeaf = home.storageProof[home.storageProof.length - 1];
        slotLeaf[slotLeaf.length - 1] ^= 0x01;
        vm.expectRevert();
        _sync(home, _homeSigners(0));

        _sync(_block(0), _homeSigners(0));
    }

    function testProofOfAnotherAccountIsRejected() public {
        address stranger = issuer.create(_list(_ecdsa(other)), 0);
        HomeBlock memory home = _block(0);
        _latest(home);
        vm.expectRevert();
        PortableUpdates(stranger).syncFromHome(home.header, home.accountProof, home.storageProof, _homeSigners(0));
    }

    function testSingletonRejectsSync() public {
        HomeBlock memory home = _block(0);
        _latest(home);
        vm.expectRevert(AccountAuth.InvalidImplementation.selector);
        core.syncFromHome(home.header, home.accountProof, home.storageProof, _homeSigners(0));
    }
}
