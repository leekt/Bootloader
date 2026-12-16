# Bootloader

[BootloaderFactory](src/BootloaderFactory.sol) creates a deterministic ERC-1967 proxy. [Bootloader](src/Bootloader.sol) stores a nonempty ordered list of ERC-7913 credentials. **Every current signer approves the same digest.** The account can rotate the list, install another implementation or do both in order.

Bootloader and AccountModular share [one ERC-7821 entry point](src/IPortableAccount.sol). Signed updates go in `opData`. Bootloader requires an empty application batch. Once AccountModular is installed, an approval can also cover application calls after a rotation or transport change.

The [examples](src/examples) show how a wallet can install [AccountModular](src/examples/AccountModular.sol) and add or remove transports at runtime. The canonical contracts have no dependency on the examples.

```sh
forge test --match-contract ModularLifecycleTest -vv
```

The [example](test/TransportLifecycle.t.sol) prints the proxy, implementation, signer hash, update nonce and enabled transports at each step.

| Update nonce | Enabled transports | What happens |
| ---: | --- | --- |
| 1 | ERC-4337 | EntryPoint v0.9 deploys the account and runs the first UserOp. A signed Frames request fails at the missing route. |
| 2 | ERC-4337 and Frames | A UserOp installs Frames during validation. Both transports run a marker call. |
| 3 | Frames | A modeled SENDER call removes ERC-4337. A fresh frame succeeds and a freshly signed UserOp fails at the missing validation route. |

## Contract layout

| Source | Responsibility |
| --- | --- |
| [BootloaderFactory](src/BootloaderFactory.sol) and [Bootloader](src/Bootloader.sol) | Predict and deploy the proxy, initialize the ordered signer list, authorize rotation and install a destination. |
| [IPortableAccount and UpdateExecution](src/IPortableAccount.sol) | Define the common selectors and the canonical ERC-7821 encoding for signed updates. |
| [auth](src/auth) and [constants](src/Constants.sol) | Share the ordered signer layout and update nonce, verify approvals and new-key proofs, and install implementations. |

### Example contracts

| Source | Responsibility |
| --- | --- |
| [AccountModular](src/examples/AccountModular.sol) and [AccountUpdates](src/examples/AccountUpdates.sol) | Activate the account, route calls, manage transports and apply authorized signer or implementation updates. |
| [Verifiers](src/examples/Verifiers.sol) | Check secp256k1, leanSPHINCS and composite signatures using ERC-7913. |
| [Example constants](src/examples/ExampleConstants.sol) | Define the storage slots, modes and message types used by the example account and its transports. |
| [BatchExecution](src/examples/BatchExecution.sol) | Validate and run atomic batches for the account and its external executors. |
| [Transport modules](src/examples/transports) | Authenticate protocol callers and expose optional execution routes. |
| [MetaMask Delegation Framework v1.3.0](https://github.com/MetaMask/delegation-framework/tree/v1.3.0) | The external singleton validates delegation chains, checks revocation, runs caveat hooks and calls the root delegator. |
| [TransportConfigs](src/examples/TransportConfigs.sol) | Build the wallet's selector and executor lists for the supplied modules. |

## Install a transport

A configuration is `(address module, bytes4[] selectors, address executor)`. The module must have deployed code and at least one selector or executor. Each selector and executor belongs to one module. Native account functions are reserved.

**The activated proxy can always call its own `execute` without installing a transport.** The proxy address is reserved, so `executorFor(proxy)` stays zero. External callers need a registered executor for ordinary batches. A relayer with a valid signed update can use the native `opData` mode even after the last transport is removed. Both paths respect pending UserOps and reentrancy checks.

**An installed module has full account privileges.** The proxy uses `delegatecall`, so the module can change any proxy storage, including the signer list and implementation. The owner approves an address. If the code or its dependencies change, the new behavior is trusted immediately. Review each module before signing.

| Module | Selectors routed by the account | Registered executor |
| --- | --- | --- |
| [Transport4337](src/examples/transports/Transport4337.sol) | `validateUserOp`, `entryPoint`, `executionHash`, `validationUpdateHash` | EntryPoint v0.9 with the matching pending UserOp |
| [TransportFrames](src/examples/transports/frames/TransportFrames.sol) | `verifyFrame`, `frameLogic` | None. An approved SENDER frame calls the proxy directly. |
| [Transport1271](src/examples/transports/Transport1271.sol) | `isValidSignature` | None. The caller and message are signed. |
| [Transport7710](src/examples/transports/Transport7710.sol) | `redeemDelegations`, `executeFromExecutor` | The selected delegation manager, for `executeFromExecutor` only |

For a custom transport, deploy the module, choose its selectors and optionally assign an executor. A module that only handles selectors can inherit [Transport](src/examples/transports/Transport.sol). To expose `execute` to an external executor, inherit [BatchTransport](src/examples/transports/BatchTransport.sol) and implement `_authorizeExecution()`. The [account interface](src/examples/transports/ITransportAccount.sol) exposes the current signer list, authority and executor bindings without requiring modules to know the storage layout. See `CustomTransport` in the [module tests](test/AccountModular.t.sol).

### First use

[BootloaderFactory](src/BootloaderFactory.sol) alone issues CREATE2. Its constructor deploys one fixed Bootloader. Use a nonempty ordered `(address verifier, bytes key)[]` for every operation, including a one-element list. Each verifier must have deployed code and each key must be nonempty. Exact duplicate pairs revert. The same verifier may appear with distinct keys. Order is part of identity.

```text
setup    = abi.encodeCall(Bootloader.initializeBootloader, (initial))
creation = ERC1967Proxy.creationCode || abi.encode(bootloader, setup)
proxy    = last20(keccak256(0xff || factory || bytes32(nonce) || keccak256(creation)))
```

The caller supplies a uint256 CREATE2 salt `nonce` per account. The same initial list and nonce always predict the same address. Different nonces deploy distinct proxies whose update nonce still starts at zero. Only the factory can set the initial list during construction. `getAddress(initial, nonce)`, `create(initial, nonce)` and `createAccount(initial, nonce, calls, signature)` run identical structural checks. **On-chain prediction needs verifier code on that chain.** The checks make no verifier calls. They cannot establish key format, possession, future availability or support for another transport. The [example verifiers](src/examples/Verifiers.sol) use a 20-byte ECDSA address or the 36-byte leanSPHINCS `P || root`. A custom verifier only needs the [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifier ABI.

| Route | Fresh proxy | Existing proxy |
| --- | --- | --- |
| `factory.create(initial, nonce)` | Anyone can deploy. Bootloader stays installed with the original list and update nonce zero. No signature, setup or execution. | Returns the same address without calling or resetting it, even after rotation or migration. The initial list must still pass validation. |
| `factory.createAccount(initial, nonce, calls, signature)` | Deploy and authorize the entire ordered call list in the same transaction. | Reverts. Use the proxy directly with its current authority. |
| Signed ERC-4337 and Frames adapters | Same CREATE2 issuer, same list and fresh-only signed flow. The adapter is the signed route. | Direct calls to the creation methods revert. EntryPoint v0.9 skips initCode if code exists. Omit the Frames deploy frame for an installed account. |

Permissionless deployment can precede a wallet's prepared first-use request. Bare Bootloader has no transport hooks. In this case obtain a direct `execute` approval bound to the relayer, install the wallet and submit a fresh request without deployment. The relayer cannot use the old adapter-bound signature. See [the regression test](test/SignerPolicy.t.sol).

### Shared signer storage

[KeyConfig.Layout](src/auth/KeyConfig.sol) matches [Kassandra's PR #3](https://github.com/kassandraoftroy/lean-account/blob/0eac2ec1870054362d0d317db009ece75614141a/src/IPortableAccountCore.sol). The ERC-7201 root `leanaccount.storage.LeanAccount` is `0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00`. Its first word is the array length. Each pair uses two words starting at `keccak256(abi.encode(root))`, with Solidity's short or long `bytes` representation. The uint256 update nonce is at `root + 1`, the portable nonce at `root + 2`, the signer root at `root + 3` and the last synced home block at `root + 4`. Activation, module routes and EntryPoint nonces remain separate. [The independent reader](test/PortableLayout.t.sol) checks both key sizes against raw storage.

`signers()` returns the full ordered list. `updateNonce()` starts at zero. Rotation, migration and each runtime transport change consume one nonce apiece. Rotation followed by migration consumes two. An implementation-only switch preserves the native list. `checkSigners(list)` on the native **implementation** validates a proposed list and returns the namespace. It rejects calls through a proxy. It makes no statement about a transport's support for those credentials.

**Fresh deployments only.** The old singleton and separate update nonce slots are never read or imported. Upgrading an existing singleton proxy in place would leave the new layout uninitialized. Existing bytecode and proxies keep their original behavior. This PoC supplies no conversion. Neither signatures nor deterministic addresses carry over from the old encoding.

CREATE2 excludes the route, destination, setup, approvals and application calls. A local rotation changes authority only on the chain where it executes. A [portable update](#portable-updates) can replay on other chains. On an [undeployed chain](test/UndeployedChain.t.sol), the original list still controls first use, even at a funded address. Choose keys you can protect for that entire period. The examples cover an [offline PQ key](test/PqRoot.t.sol), a [native ECDSA and PQ list](test/OrderedSigners.t.sol) and a [composite AllOfVerifier credential](test/AllOfRoot.t.sol). A composite credential has its own key and signature format and a different address from a native two-entry list.

### ABI and address changes

| Function | Selector |
| --- | --- |
| `initializeBootloader((address,bytes)[])` | `0xf230edee` |
| `signers()` | `0x46f0975a` |
| `checkSigners((address,bytes)[])` | `0x76429de9` |
| `getAddress((address,bytes)[],uint256)` | `0x8ddbe1b0` |
| `create((address,bytes)[],uint256)` | `0xa5920159` |
| `createAccount((address,bytes)[],uint256,bytes[],bytes)` | `0xd9ffa247` |
| `execute(bytes32,bytes)` | `0xe9ae5c53` |
| `supportsExecutionMode(bytes32)` | `0xd03c7914` |
| `setSigners((address,bytes)[],bytes[])` | `0x5c7ba10f` |
| `updateSigners((address,bytes)[],bytes[])` on AccountModular | `0xb904b653` |
| `signedUpdateHash(address,bytes[],(address,uint256,bytes)[],uint256)` on AccountModular | `0x4722d590` |
| `migrate(address,bytes)` | `0xc3fbb6fd` |

Both implementations replace `executeWithSignature` with `execute`. Bootloader keeps its EIP-712 `Execute` and `AcceptKey` types. AccountModular's new `SignedUpdate` includes the route and every application call. The factory and adapter ABIs, proxy construction recipe, signer storage and transport signature formats are unchanged. The new factory bytecode changes the factory and proxy CREATE2 addresses. Recompute the proxy address, verifying contract, action bytes and signatures for this build. Existing deployments keep their original code.

Matching the [reference issuer recipe](https://github.com/kassandraoftroy/lean-account/blob/0eac2ec1870054362d0d317db009ece75614141a/src/BootloaderFactory.sol) does not imply equal factory addresses, implementation addresses or proxy init code across builds. The table compares this build with `cb1e0bd` using account salt nonce zero. The example ECDSA and leanSPHINCS verifier addresses are unchanged.

| Address | `cb1e0bd` | Current build |
| --- | --- | --- |
| Factory | `0x31A25E7c75E03bE64635c05f7C604B4D7539f06B` | `0xd4A670ECFcD88Bc2347B658B6DCeF505DAe5919f` |
| Bootloader | `0x578b7E68A065a6dE4fEE19DFAb6593fF66CaeB6B` | `0x1dc40e4e30a6659A6744cB6e5d307D61D98379eb` |
| ECDSA proxy | `0x0F76ca8e2c6B8Bdc9418ae5fb03fc5798b1c7B7E` | `0xF45FB73A58FcCE83912Bf095107592EE10DA9f0e` |
| SPHINCS proxy | `0x199EDbf43Da7a5179471A6A9D25393136989af8C` | `0xB6F59891062A767c4B2724407b2142421c735009` |
| AccountModular | `0xD5656743A650b1449d8e22Ec7535cEf32CB01d32` | `0x8f92670Aa61C9FC4158b4464290C2033C3FEE83A` |
| Transport4337 | `0x9242697c19dFAFa8035E491f23A534bc27e0834E` | `0x27aBbf3447f0B74c111dA943C0995Cc252cA1a3A` |
| Transport7710 | `0x5766Ca2C9993E739c8D6d54e586125E83B76A76e` | `0x5766Ca2C9993E739c8D6d54e586125E83B76A76e` |
| Factory4337 | `0x994421c806C9a67918Fa90DD82a6012ff42CB0EE` | `0x58b0DF0A7Ae24B442112761172F03990C39B3B01` |
| FactoryFrames | `0xcB46B871beecf201056e034A10D2Ed77A916C311` | `0x4F8119e2E891b6f7129B4E77c0D8baF295D41d75` |

In the [ordered fixtures](src/examples/vectors.json), ECDSA followed by leanSPHINCS predicts `0xDE6d11AC147787c49d244A52690339690D4ca2fb`. Reversing those same pairs predicts `0x0bda084670F670fBEC7D0F6Af5331766d74c468F`. The repeated 36-byte key in these address fixtures illustrates encoding. [Hybrid authorization tests](test/OrderedSigners.t.sol) generate real keys and signatures.

### ERC-7821 signed updates

Use [ERC-7821 single-batch mode with opData](https://eips.ethereum.org/EIPS/eip-7821#specification), right-padded to 32 bytes. The exact mode is `0x0100000000007821000100000000000000000000000000000000000000000000`. Both implementations reject nested batches, noncanonical encodings and attached ETH on this route.

```solidity
// Call = (address target, uint256 value, bytes data)
bytes memory opData = abi.encode(route, updates, authorization);
account.execute(BATCH_OPDATA_MODE, abi.encode(calls, opData));
```

| Field | Bootloader | AccountModular |
| --- | --- | --- |
| `Call[] calls` | Empty | Optional atomic application batch. Must be empty for migration. |
| `address route` | Factory's original caller or the direct relayer | Named relayer or zero for any relayer |
| `bytes[] updates` | One or two ordered self-calls, shown below | Same portable actions, or a standalone transport change |
| `bytes authorization` | Framed signatures | `uint256(deadline)` as 32 big-endian bytes followed by framed signatures |

Each signed request requires an update. The signed authority includes `updateNonce`, which advances with each change. Use basic mode for standalone application calls after installation. The installed account itself may also omit `opData` in the optional mode by passing just `abi.encode(calls)`. The ERC-4337 executor accepts only basic mode for application batches. ERC-7710 uses its own callback and execution modes. A wallet should display the updates inside `opData` even when the outer application list is empty.

#### Bootloader

Call `factory.createAccount(initial, nonce, updates, signature)` for signed first use. The factory builds the above payload with its original caller as `route` and an empty application batch. The proxy verifies all signers active before the first update over one ordered request.

| Allowed calls | Result | Nonce change |
| --- | --- | ---: |
| `[setSigners(next, proofs)]` | Stay on Bootloader with the new ordered list. | +1 |
| `[migrate(implementation, initData)]` | Install the destination and run its initializer. | +1 |
| `[setSigners(next, proofs), migrate(implementation, initData)]` | Replace the list and install the destination atomically. | +2 |

Only the proxy itself can call `setSigners` and `migrate(address,bytes)`. Migration ends the call list. A failed approval, proof or initializer rolls back the entire call, including first-use deployment.

**To [migrate later](test/BootloaderExecution.t.sol)**, read `signers()` and `updateNonce()` on the deployed proxy. Every current signer approves a fresh request. Its named relayer calls `execute` on the proxy. Bootloader advertises only the update mode.

#### Wallet signing

Use the [EIP-712](https://eips.ethereum.org/EIPS/eip-712#definition-of-encodedata) domain `Bootloader`, version `1`, the chain ID and the predicted proxy as verifying contract. Compute `state = keccak256(abi.encode(implementation, updateNonce, currentSigners))` with the active implementation address and the whole ordered array.

* All current keys sign `Execute(bytes32 state,address route,bytes[] calls)`. The historical typed-data field `calls` contains the **updates**. The outer ERC-7821 application list is always empty here.
* For each fresh pair, sign `AcceptKey(bytes32 state,bytes32 nextSigners,uint256 index)` with the same pre-update state, `keccak256(abi.encode(next))` and the zero-based new index. Pass the proof raw in `proofs[i]`. Retained pairs have empty entries, even when reordered.
* Concatenate `uint16_be(length) || rawSignature` once per current signer in storage order, without an outer count. Each verifier must return exactly one ABI word with `0x024ad318` left-aligned and zero padding. Extra bytes, missing signatures and boolean responses fail. ECDSA uses `r || s || v` with v = 27 or 28. For the example leanSPHINCS verifier, sign `digest || 0x00000000`. The signed Bootloader route has no deadline. See [SignerValidation at the reference pin](https://github.com/kassandraoftroy/lean-account/blob/0eac2ec1870054362d0d317db009ece75614141a/src/SignerValidation.sol) for the framing and verifier return value.

This ethers v6 example starts with two ECDSA signers. The first is retained. The successor proves possession at index 1. Both original signers approve the rotation, then the new pair approves migration. Run inside an async function with the relayer-connected factory, compiled interfaces, deployed verifier and implementation addresses, chain ID and three local test wallets.

```js
const { AbiCoder, Contract, concat, dataLength, keccak256, toBeHex, zeroPadBytes } = require("ethers");
const abi = AbiCoder.defaultAbiCoder();
const mode = zeroPadBytes("0x01000000000078210001", 32);
const encode = (calls, route, updates, authorization) => abi.encode(
  ["tuple(address target,uint256 value,bytes data)[]", "bytes"],
  [calls, abi.encode(["address", "bytes[]", "bytes"], [route, updates, authorization])]
);
const list = "tuple(address verifier,bytes key)[]";
const initial = [[verifier, owner.address], [verifier, coOwner.address]];
const next = [initial[0], [verifier, successor.address]];
const proxy = await factory["getAddress((address,bytes)[],uint256)"](initial, 0);
const bootloader = await factory.bootloader();
const boot = new Contract(proxy, bootInterface, factory.runner);
const route = await factory.runner.getAddress();
const domain = { name: "Bootloader", version: "1", chainId, verifyingContract: proxy };
const state = (signers, nonce) => keccak256(abi.encode(
  ["address", "uint256", list], [bootloader, nonce, signers]
));
const execute = { Execute: [
  { name: "state", type: "bytes32" }, { name: "route", type: "address" },
  { name: "calls", type: "bytes[]" }
] };
const accept = { AcceptKey: [
  { name: "state", type: "bytes32" }, { name: "nextSigners", type: "bytes32" },
  { name: "index", type: "uint256" }
] };
const frame = raw => concat([toBeHex(dataLength(raw), 2), raw]);
async function approval(wallets, state, calls) {
  const signatures = await Promise.all(wallets.map(wallet =>
    wallet.signTypedData(domain, execute, { state, route, calls })));
  return concat(signatures.map(frame));
}
const before = state(initial, 0);
const nextHash = keccak256(abi.encode([list], [next]));
const proof = await successor.signTypedData(domain, accept, {
  state: before, nextSigners: nextHash, index: 1
});
const rotate = bootInterface.encodeFunctionData("setSigners", [next, ["0x", proof]]);
const signed = await approval([owner, coOwner], before, [rotate]);
await (await factory.createAccount(initial, 0, [rotate], signed)).wait();

const init = modularInterface.encodeFunctionData("activate", [nextHash, []]);
const migrate = bootInterface.encodeFunctionData("migrate(address,bytes)", [implementation, init]);
const current = state(await boot.signers(), await boot.updateNonce());
const sig = await approval([owner, successor], current, [migrate]);
await (await boot.execute(mode, encode([], route, [migrate], sig))).wait();
```

For a single transaction, use `approval([owner, coOwner], before, [rotate, migrate])` and supply both calls to `createAccount` with the same salt nonce. To deploy without any approvals, call `factory.create(initial, nonce)` and submit the signed rotation directly on the proxy at update nonce zero. For ERC-4337, sign the installation first with the adapter route, then build and independently sign the UserOp as in the [hybrid test](test/OrderedSigners.t.sol).

For a migration, the [installation code](src/auth/AccountAuth.sol) checks that the destination has code and is distinct from the proxy and Bootloader. It switches the ERC-1967 implementation and calls the proxy with the signed initializer. The initializer sees the proxy as `msg.sender`. It must have at least a four-byte selector and revert on failure. A redirect to another implementation reverts. Bootloader does not require UUPS, a particular activation slot or a destination authority getter.

**Review the destination's effective authority before signing.** A permissive fallback can accept incorrect setup bytes. AccountModular checks the expected signer hash and continues the shared nonce. A foreign account defines its own key configuration and replay rules.

### Runtime changes

Once AccountModular is active, sign the following EIP-712 type under the same proxy domain. The current authority approves both arrays in order, including each target, value and calldata. The deadline is inclusive. The `signedUpdateHash` getter computes the digest for the current state. The [ethers example](script/deployment-vectors.cjs) computes the same digest for two calls in the `updateDigest` fixture.

```text
SignedUpdate(bytes32 state,address route,bytes[] updates,Call[] calls,uint256 deadline)Call(address target,uint256 value,bytes data)
```

To install Frames with a named relayer, build a standalone update and collect all current approvals.

```solidity
bytes[] memory updates = new bytes[](1);
AccountModular.Transport memory config = TransportConfigs.frames(moduleFrames);
updates[0] = abi.encodeCall(AccountModular.installTransport, config);
Call[] memory calls = new Call[](0);
bytes32 digest = account.signedUpdateHash(route, updates, calls, deadline);
// Concatenate one framed signature per current signer over digest.
bytes memory authorization = abi.encodePacked(uint256(deadline), framedSignatures);
account.execute(BATCH_OPDATA_MODE, abi.encode(calls, abi.encode(route, updates, authorization)));
```

An optional application batch runs after the signed update. Zero and proxy targets are disallowed. A failed call reverts the whole request, including the update. A migration must end the request. [The execution tests](test/UpdateExecution.t.sol) cover this distinction, replay, route binding and rollback. The ERC-4337 validation path below has separate failure semantics.

To remove a module, set `updates[0] = abi.encodeCall(AccountModular.removeTransport, module)` and sign the new change. An authenticated self-call may invoke management functions directly. Removal clears the stored routes without calling the module. It works even if the module has disappeared. Signed updates and native self-execution remain available after removal of the last module.

To change a module's trusted contract without reinstalling its selectors, sign `updates[0] = abi.encodeCall(AccountModular.setTransportExecutor, (module, nextExecutor))` as a standalone update. Use `address(0)` to clear the binding. An executor-only module with no selectors must be removed instead. Each change advances the account update nonce and invalidates previous authority-bound signatures, even if the old address is restored.

Read `transport(module)`, `transportFor(selector)`, `transportExecutor(module)` and `executorFor(caller)` on the proxy. Discover changes through `TransportInstalled`, `TransportExecutorChanged` and `TransportRemoved`.

The installed authority uses `keccak256(abi.encode(implementation, updateNonce, signers))`. The account accepts `setSigners` and `migrate` as well as their installed aliases `updateSigners` and `updateImplementation`. Each fresh pair signs `keyProofHash(keccak256(abi.encode(next)), i)`. Retained pairs use empty entries. A paired update uses the pre-update authority and advances the nonce twice. Authenticated transports can still use `executeUpdates(nonce, updates)` as a self-call. Pass the raw update array directly in signed `opData`.

### Implementation changes

Bootloader and the installed wallet first switch the ERC-1967 implementation, then call the proxy with the signed initialization data. A failed initializer rolls back the switch. The caller can query `checkSigners` on a candidate before signing. Migration does not require this query or infer setup semantics from the initializer selector.

The installed wallet’s optional [IAccountSigner](src/examples/IAccountSigner.sol) profile uses [ERC-165](https://eips.ethereum.org/EIPS/eip-165) ID `0x585b99f7`. It exposes `signers()` and `signerHash()`, where the hash is `keccak256(abi.encode(signers()))`. If the destination advertises this profile, the wallet checks both getters against the complete effective list after setup. Other destinations require explicit setup and determine their own authorization policy. Review dormant permissions before returning to an older implementation.

The signer array stays populated during setup. Initializers that require an empty array at the same slot, including the old LeanAccount at `9b9fda7`, are unsupported. Sharing a storage layout with Kassandra’s PR #3 does not establish two-way migration. Its setup order and migration API differ.

The [destination tests](test/Destinations.t.sol) exercise first use and validation-time upgrades with unmodified implementations. Use an update-only UserOp with empty `callData` to leave the modular account. A nonempty follow-up requires the destination to retain the exact ERC-4337 transport and executor for that pending operation.

| Tested target | Signed initializer and next authorization |
| --- | --- |
| [Yoav's Bunker](https://github.com/yoavw/bunker_mode_account/blob/5a74bbea54e0e26a94560944faceb63568421fc3/contracts/src/SimpleBunkerModeAccount.sol) | `initialize(address[])` with fresh, independently authorized keys. A raw ECDSA signature over `userOpHash` authorizes `rotateAndExecute(next, calls)`. The destination records retirement. |
| [leekt Bunker](https://github.com/leekt/BunkerAccount/blob/9d0fc019f67894c7b1d5c9f72e83bbba17116665/src/BunkerAccount.sol) | `initialize(address,address)` with fresh keys. The next UserOp uses a signer-specific nonce, a raw signature and Bunker's own rotation mode. Its primary keys cannot authorize raw ERC-1271 messages. |

Both two-key Bunker examples deliberately grant **either key** authority. The Bootloader has no one-time key policy. Use fresh signing streams for each chain. The tests exercise these policies locally.

### Portable updates

An account brings its home-chain signers to another chain in one of two ways. Anyone can submit either one to the proxy, on Bootloader or on the installed wallet. A UserOp, a Frames transaction or a plain call can carry it. Both are plain calls next to the ERC-7821 `execute` route. They need no relayer, because the proof or the signed update is the whole authorization.

**Storage-proof sync.** Ethereum is the home chain. Every list change writes `signerRoot() = keccak256(abi.encode(signers))` to one storage word at `root + 3`. `syncFromHome(header, accountProof, rootProof, homeSigners)` checks the header against the newest Ethereum block that [HomeHeaders](src/examples/HomeHeaders.sol) reports on this chain, then walks the `eth_getProof` account and storage proofs for this address to that word. The submitted list must hash to the proven root. The sync only moves forward: it needs a block newer than the last synced one, and it advances `portableNonce`, so every signed update prepared before it stops applying. HomeHeaders has one CREATE2 address on every chain. On OP Stack chains it reads the L1Block predeploy. Elsewhere it reports no home block, so sync reverts there and only signed updates apply.

**Signed update.** `applyPortableUpdate(update, signatures, keyProofs)` applies a rotation, a migration or both. The update names its chain (`chainId`, or zero for every chain) and the state it replaces (`replaces`, which must equal `portableState()` = `keccak256(abi.encode(implementation, portableNonce, signers))`). Both are inside the signed EIP-712 digest. Every current signer approves the digest, and every new signer proves possession over the same digest. Each update advances `portableNonce` once. Local updates and transport changes advance only `updateNonce`.

A wallet can compute the whole signed history offline, because the state before each step is known. A replayed, reordered or older step reverts, even after a rotation back to an earlier list. A local rotation or a local first migration stops the signed chain on that chain. A migration initializer must be accepted by `isPortableSetup(selector)` on the destination, so payments and other app calls stay local.

Signatures alone cannot revoke the initial list on a chain that has not imported the history: a leaked initial key can sign a different history and apply it first ([test](test/PortableHistory.t.sol)). A later storage-proof sync overrides a forked signer list, because it adopts the home root whatever the local state is ([test](test/HomeSync.t.sol)). It cannot undo a migration: once the leaked key installs code without `syncFromHome`, the sync reverts and the funds are gone ([test](test/LeakedInitialKey.t.sol)). The proof fixture comes from Anvil via [script/home-proof-fixture.sh](script/home-proof-fixture.sh).

## Protocol behavior

### ERC-4337

The [factory adapter](src/examples/transports/FactoryAdapters.sol) accepts the configured SenderCreator. Sign the Bootloader calls with the adapter as `route`, build `initCode = adapter[20] || abi.encodeCall(FactoryAdapter.createAccount, (initial, nonce, calls, signature))`, then sign the UserOp using the installed authority. The account has no scheme-specific retirement policy. Choose credentials suitable for every required signature. Nonces cannot prevent exposure from dropped transactions, orphaned blocks or use on other chains.

All current signers approve an ordinary UserOp over `Execution(bytes32 state,bytes32 userOpHash)`. For an update, use the proxy's `validationUpdateHash(userOpHash, change)` and encode `"BL01" || uint32_be(change.length) || change || framedSignatures`. The approval covers the entire `executeUpdates` call and the UserOp hash. Use empty `callData` for an update alone, including when removing ERC-4337 through itself.

For an application, use the [ERC-7821](https://eips.ethereum.org/EIPS/eip-7821) atomic batch `execute(bytes32(bytes1(0x01)), abi.encode(calls))`. Calls are nonempty, canonically encoded tuples of `(address target, uint256 value, bytes data)`. The account and supplied modules reject zero and self targets inside the batch. A failed call reverts the entire batch.

Mandatory updates commit in validation. Pending execution binds the implementation, module, UserOp hash and exact calldata. A pending call blocks further validation and reconfiguration. An application revert or out-of-gas error leaves the update and consumed authorization in place when the bundle settles. A failed mandatory update prevents application execution. A reverted bundle unwinds all changes.

#### Estimation for a deployed ECDSA account

[ERC-4337](https://eips.ethereum.org/EIPS/eip-4337#smart-contract-account) recommends completing normal validation work for gas estimation. The live module checks the batch for a well-framed dummy approval, then reports signature failure without changing signers, switching code or arming execution. Such a simulation can still miss the cost of a state transition and all application work.

Use the [wallet helper](src/examples/estimate.cjs) with ethers v6 and an RPC supporting `eth_call` state overrides. Pass a packed v0.9 UserOp with real calldata, gas fields and nonce. Supply the exact `executeUpdates` bytes including the successor proof, or `"0x"` for an ordinary operation.

```js
const { estimate } = require("./src/examples/estimate.cjs")
const result = await estimate(provider, packedUserOp, change)
console.log(result.preOpGas, result.paid)
```

The helper pins a block, uses [EntryPointSimulations](https://github.com/eth-infinitism/account-abstraction/blob/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410/contracts/core/EntryPointSimulations.sol) and scopes a disposable public key to one proxy, active raw key and approval digest in a [simulation-only verifier](test/helpers/EstimateVerifier.sol). The account's signer storage stays unchanged during signature verification. New-key proofs still use their actual keys. Both overrides expire with the RPC call. Never deploy the fixture as a wallet verifier.

The estimator requires a deployed proxy, exactly one signer using the pinned ECDSA verifier and no paymaster. It rejects multi-signer lists. `preOpGas` includes pre-verification gas. `paid` is the simulated charge. Neither value directly gives a submission gas limit. Check the application outcome separately. The optional target's success flag describes the observation call only. Re-simulate the final signed operation without a verifier override. A public bundler may use a different estimation method.

### Frames

Deploy `FrameClaims(helper, proof, secpVerifier, sphincsVerifier)` with separately deployed dependencies, then `TransportFrames(frameClaims)`. During static VERIFY, [FrameClaims](src/examples/transports/frames/FrameClaims.sol) resolves all current signers and requires a distinct proof claim for every credential over the same transaction digest. Missing, unresolved and duplicate claims fail. Custom verifiers may expose [frameClaim](src/examples/transports/frames/IFrameVerifier.sol). The route permits one final SENDER self-call.

The [Cancun model](test/helpers/FrameSetup.sol) follows [EIP-8141 at 7dbd3287](https://github.com/ethereum/EIPs/blob/7dbd3287/EIPS/eip-8141.md). A failed VERIFY unwinds DEFAULT deployment. A failed SENDER consumes the protocol nonce and reverts that call. State changes run in the authorized SENDER self-call. The model omits client fees and state-gas accounting. The [helper](src/examples/transports/frames/FrameHelper.yul) and [test creation code](test/fixtures/FrameCode.sol) come from [9b9fda7](https://github.com/ethereum/lean-account/tree/9b9fda777ffcbdd70bfe8a6920f2debe82c12895).

### ERC-7710 with MetaMask Delegation Framework

Use the [published v1.3.0 singleton](https://github.com/MetaMask/delegation-framework/blob/v1.3.0/documents/Deployments.md) at `0xdb9B1e94B5b69Df7e401DDbedE43491141047dB3` on supported chains. No account-local manager deployment is needed. **Choosing a manager grants execution authority.** Verify its code on the intended chain. For a contract delegator, install both routes:

```solidity
AccountModular.Transport[] memory routes = new AccountModular.Transport[](2);
routes[0] = TransportConfigs.erc1271(module1271);
routes[1] = TransportConfigs.erc7710(module7710); // or erc7710(module7710, trustedManager)
```

The [transport](src/examples/transports/Transport7710.sol) has two entry points:

- **Redeemer:** an authenticated self-call to `redeemDelegations(bytes[],bytes32[],bytes[])` forwards the three arrays to the configured manager. The manager sees the **proxy** as delegate, not its signing key. Only the proxy may forward: MetaMask treats an ABI-encoded empty `Delegation[]` as self-authorization. An EOA delegate calls the manager directly.
- **Delegator:** only the configured manager can call `executeFromExecutor(bytes32,bytes)`. The application sees the delegator proxy as caller. This transport does not expose `execute` or allow delegated account updates.

A Frames SENDER self-call can use the forwarder. An ERC-4337 UserOp can put the manager call directly in its signed batch to redeem **another** wallet's grant. A pending UserOp prevents a manager callback into the same account. See the [two-wallet tests](test/Transport7710.t.sol).

Use `setTransportExecutor(module7710, nextManager)` via a [signed update or self-call](#runtime-changes). Setting it to zero disables forwarding and callbacks while keeping the selectors installed. Removing the module clears all three routes. To revoke one grant instead, the delegator calls `disableDelegation` on the manager.

#### Permissions and signatures

[ERC-7710](https://eips.ethereum.org/EIPS/eip-7710) standardizes redemption, not the permission format. Each `permissionContexts[i]` is `abi.encode(Delegation[])`, ordered leaf to root. Use the [Framework types](https://github.com/MetaMask/delegation-framework/blob/v1.3.0/src/utils/Types.sol) and matching ERC-7579 mode and execution for each tuple.

For contract delegators, the [manager](https://github.com/MetaMask/delegation-framework/blob/v1.3.0/src/DelegationManager.sol) calls ERC-1271 `isValidSignature` with its EIP-712 delegation digest. Sign `AccountSignature(bytes32 state,address caller,bytes32 hash)` in the Bootloader domain of the **delegator proxy**, with its current authority hash, the **manager** as caller and that digest as `hash`. Put the concatenated length-prefixed signatures in current signer order in `delegation.signature`. See the [signature example](test/Transport1271.t.sol) and [hybrid signer test](test/OrderedSigners.t.sol).

**Grants are not single-use by default.** Use signed caveats such as `ExactExecutionEnforcer` (or `ExactExecutionBatchEnforcer`) and `LimitedCallsEnforcer` for one exact action. The old packed contexts, per-account manager nonce, signed gas budget and update suffix are not supported. Existing wallets must remove the old module, upgrade to the executor-aware `AccountModular`, install the new routes and issue new grants.

The callback supports default and TRY modes for packed singles (`target[20] || value[32] || calldata`) and canonical nonempty batches (`abi.encode(calls)`). Zero and self targets are forbidden. Default failures revert atomically. TRY returns per-call results and emits `TryExecuteUnsuccessful` on failure; caveats can further restrict modes. Account self-execution and ERC-4337 remain atomic-only.

## Local checks

Use Foundry 1.9.0 and Solidity 0.8.28 with the pinned libraries.

```sh
git submodule update --init
git -C lib/lean-account submodule update --init
git -C lib/bunker submodule update --init contracts/lib/openzeppelin-contracts
forge fmt --check
forge test -vv
forge build --sizes
./script/check-boundaries.sh
./script/check-destinations.sh
./script/measure-first-use.sh
```

The [delegation checks](script/check-destinations.sh) verify the `lib/delegation-framework` pin and replay MetaMask's published CREATE2 inputs for the singleton and three enforcers on a local EVM. The release pins solc 0.8.23, so the 0.8.28 project uses its ABI and deployment bytecode directly. No nested Framework submodules, RPC, or browser extension are needed.

To reproduce the [deployment vectors](script/deployment-vectors.cjs) and run the optional Anvil RPC comparison, install ethers in a temporary directory after building.

```sh
deps=$(mktemp -d)
npm install --prefix "$deps" --no-save ethers@6.16.0
NODE_PATH="$deps/node_modules" node script/deployment-vectors.cjs | diff - src/examples/vectors.json
NODE_PATH="$deps/node_modules" ./script/measure-first-use.sh --estimate
```

The [RPC check](script/check-estimation.cjs) observed these `preOpGas` values on a deployed account using a pre-verification gas field of 60,000. The dummy signature produced zero new marker calls. Both other runs executed the marker once. No RPC simulation persisted a write.

| Request | Dummy | Scoped estimate | Signed |
| --- | ---: | ---: | ---: |
| Ordinary | 121,837 | 130,572 | 125,987 |
| Signer rotation and execution | 123,316 | 170,841 | 165,809 |

The [benchmark](script/measure-first-use.sh) replays signed first-use transactions through [EntryPoint v0.9](https://github.com/eth-infinitism/account-abstraction/tree/b36a1ed52ae00da6f8a4c8d50181e2877e4fa410) on a disposable Cancun Anvil node. Receipt gas covers the full local transaction and can vary with the signed bytes. Each case installs the ERC-4337 module and runs one marker call with no paymaster. Public bundler acceptance is unverified.

| First use | Signatures | initCode bytes | ABI UserOp bytes | handleOps bytes | Receipt gas | Change from `cb1e0bd` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ECDSA | 2 | 1,112 | 2,048 | 2,148 | 666,525 | +32,055 |
| SPHINCS | 2 | 6,712 | 13,216 | 13,316 | 1,106,015 | +43,995 |

The factory builds the ERC-7821 envelope internally, so the first-use UserOp sizes are unchanged. For a direct relay on Bootloader the new envelope adds 224 calldata bytes for the same updates and signatures. Each framed signature is 67 bytes for ECDSA or 5,648 bytes for SPHINCS. The SPHINCS UserOp exceeds the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) 8,192-byte limit.

| Contract | Runtime bytes | Change from `cb1e0bd` |
| --- | ---: | ---: |
| Bootloader | 13,106 | +7,151 |
| BootloaderFactory | 3,174 | +222 |
| AccountModular | 22,690 | +7,153 |
| Transport4337 | 5,332 | 0 |
| Transport1271 | 1,642 | 0 |
| Transport7710 | 2,985 | 0 |
| TransportFrames | 834 | 0 |
| FrameClaims | 2,322 | 0 |
| Each factory adapter | 1,006 | 0 |
