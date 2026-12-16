// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {HomeSyncSetup} from "./HomeSync.t.sol";
import {PortableUpdate, PortableUpdates} from "../src/auth/PortableUpdates.sol";
import {Signer} from "../src/auth/Signer.sol";

contract ThiefImplementation {
    function isPortableSetup(bytes4) external pure returns (bool) {
        return true;
    }

    function setup() external {}

    function sweep(address payable to) external {
        to.transfer(address(this).balance);
    }
}

contract LeakedInitialKeyTest is HomeSyncSetup {
    function testLeakedInitialKeyMigratesAwayAndSyncCannotRecover() public {
        vm.deal(proxy, 5 ether);
        issuer.create(_list(_ecdsa(owner)), 0);
        ThiefImplementation evil = new ThiefImplementation();
        bytes32 genesis = PortableUpdates(proxy).portableState();
        PortableUpdate memory theft = PortableUpdate(
            FRESH, genesis, new Signer[](0), address(evil), abi.encodeCall(ThiefImplementation.setup, ())
        );
        bytes32 digest = PortableUpdates(proxy).portableUpdateHash(theft);
        PortableUpdates(proxy).applyPortableUpdate(theft, _sig(OWNER_KEY, digest), new bytes[](0));
        address payable thief = payable(vm.addr(0xbad));
        ThiefImplementation(proxy).sweep(thief);
        assertEq(thief.balance, 5 ether);
        assertEq(proxy.balance, 0);

        HomeBlock memory home = _block(0);
        _latest(home);
        vm.expectRevert();
        _sync(home, _homeSigners(0));
    }
}
