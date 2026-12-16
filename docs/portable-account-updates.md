# Cross-Chain Account Update Portability Experiment

- **Repository / branch / commit tested:** `leekt/Bootloader`, branch `feat/portable-signers`, commit `2289319a223e3ef452859124ce1ecaea8c0767fb` (merged as `leekt/Bootloader#3` into `main` at `8b2f34b`, referencing `kassandraoftroy/lean-account#4`).
- **Scope:** Prototype contracts, deterministic fixtures, and tests live strictly under `test/`. Production contracts (`src/`), ERC-7201 storage layout, and CREATE2 address derivation are unchanged.
- **Core question:** *After retiring key A, can the user recover the current account (`V2` with ordered signer `[B]`) on another chain using evidence they already have, without signing with A again or repeating an application call?*

**Short answer:** **No on unmodified contracts and unmodified payloads** (source signatures bind `sourceChainId` and carry no cross-chain permission, and `Bootloader` / `AccountModular` have no import entry point). **Yes across all three prototyped recovery paths** once cross-chain scope, transport-independent portable digests, or home-chain state proofs are supported—reaching `V2` with `[B]`, zero remaining authority for `A`, zero destination payments, and a successful fresh destination UserOp from `B`.

---

## 1. Canonical History & Deployment Assumptions

Each test runs source (`chainId = 1`) and destination (`chainId = 8453`, plus `chainId = 10` for allowlist rejection) from independent clean snapshots (`vm.snapshotState` / `vm.revertToState`) with zero shared EVM storage.

- **Counterfactual identity:** Both chains deploy `BootloaderFactory`, `Bootloader`, `Secp256k1Verifier`, `AccountModular` V1 (salt `0`), `AccountModular` V2 (salt `1`), `PaymentBox`, and `PortableRecoveryModule` through the same deterministic CREATE2 deployer (`0x4e59b44847b379578588920cA78FbF26c0B4956C`). `issuer.getAddress([A])` yields the identical counterfactual proxy address on every chain.
- **Local implementation resolution & setup:** Importers **never** execute source application calls and **never** replay opaque `initData`. Instead, the destination resolves `V1`/`V2` locally (requiring deployed code, `AccountAuth(target).checkSigners(effectiveSigners) == SIGNER_STORAGE`, ERC-165 `IAccountSigner`, and `extcodehash` matching for state proofs) and executes destination-local `AccountModular.activate(expectedSignerHash, localTransports)` when activating from a fresh chain (installing only destination-local `Transport4337`, not source's `TransportFrames`).

### Three-Step Source History

1. **Step 1 (ERC-4337 first use):** Installs `V1` with `[A]` and `[_aa(), _frames()]` via `Factory4337.createAccount`. The Bootloader installation approval (`installApproval`) and the UserOp execution signature (`op1.signature` over `marker.mark()`) are captured separately and asserted distinct.
2. **Step 2 (Frames rotation `A -> B`):** Uses the repo's EIP-8141 `FrameSetup` harness to execute `executeUpdates(nonce, [updateSigners([B], [proofB])])`. Tests prove canonical EIP-8141 `sig_hash` (PROOF calldata elided to `[claim, 65]`) differs from the RPC transaction ID (`tx_hash`, full 129-byte PROOF calldata), and A's proof verifies **only** against `sig_hash`. After Step 2, key A is retired and never passed to any recovery path.
3. **Step 3 (ERC-4337 migration `V1 -> V2` + payment):** A UserOp from `B` embeds `executeUpdates(nonce, [updateImplementation(V2, "")])` in `"BL01"` validation-update signature framing and calls `PaymentBox.pay{value: 0.1 ether}()`. Recorded logs prove `ImplementationUpdated` commits during `validateUserOp` **before** `PaymentReceived`, and the payment succeeds exactly once on source (`1` source payment, `0` destination payments).

---

## 2. Comparison of the Three Approaches

### Measured Prototype Costs vs. Unimplemented Costs

Measured in `testMeasureCalldataStorageWritesAndGas` on the canonical 3-step history (ECDSA single-signer). **Unimplemented / mocked verification costs are explicitly excluded** from the gas and calldata columns below:
- Approaches 1 & 2 (`requireExecutionProof = true`) query `MockExecutionProofVerifier` (a single `SLOAD` lookup). Real source-chain finalized execution proofs (receipt/storage MPT inclusion + consensus/light-client/bridge verification) add substantial calldata and ~50k–300k+ gas depending on bridge architecture.
- Approach 3 queries `MockStateProofVerifier` (two `SLOAD` lookups: `SIGNER_STORAGE` + ERC-1967 implementation slot). Real MPT/Verkle proof bytes and finality verification are excluded.

| Path | Dest. state | Extra approvals at signing time | Calldata bytes (excl. proof bytes) | Proxy `SSTORE` ops (unique slots) | Prototype gas (excl. real proof verification) | Leaked key A can front-run? | Survives source-only transport change? |
| --- | --- | --- | ---: | ---: | ---: | --- | --- |
| **1. Original signed history (unmodified)** | Fresh / Partial V1 | 0 | — (rejected) | — | — | N/A (rejected: missing cross-chain scope) | No |
| **1. Original signed history (explicit opt-in)** | Fresh | **0** (opt-in packed in `initData` / `verifyFrame` / nonce key) | 6,436 | 17 (14) | 550,881 | Sig-only: **Yes**; Exec-proof: **No** | **No** |
| **1. Original signed history (explicit opt-in)** | Partial V1 | **0** | 4,644 | 6 (5) | 250,824 | Sig-only: **Yes**; Exec-proof: **No** | **No** |
| **2. Portable update digest** | Fresh | **3** portable sigs (+1 portable key proof for B) across 3 steps | 3,044 | 20 (15) | 441,557 | Sig-only: **Yes**; Exec-proof: **No** | **Yes** |
| **2. Portable update digest** | Partial V1 | **2** portable sigs (+1 portable key proof for B) for Steps 2–3 | 2,340 | 8 (6) | 149,244 | Sig-only: **Yes**; Exec-proof: **No** | **Yes** |
| **3. Home-chain state proof (zero-auth follower)** | Fresh follower | **0** extra sigs | 868 | 16 (15) | 427,531 | **No** (A never has authority) | **Yes** |
| **3. Home-chain state proof (pre-installed module)** | Partial V1 | **0** extra sigs | 868 | 7 (6) | 131,283 | **No** (once synced; requires pre-installed module) | **Yes** |

### Approach-by-Approach Findings

1. **Approach 1 — Original Signed History (`PortableHistoryAndApproach1Test`):**
   - **Four separated stages:** (1) decode only designated account changes (`setSigners`, `migrate`, `updateSigners`, `updateImplementation`; reject `installTransport`/`execute`), (2) recompute actual source digest (`Execute`, EIP-8141 `sig_hash`, EntryPoint v0.9 `userOpHash` + `validationUpdateHash`) and verify signatures + incoming key proofs, (3) establish cross-chain permission, (4) verify finalized source execution.
   - **Unmodified payloads fail Stage 3 (`MissingCrossChainScope`).**
   - **Explicit opt-in can avoid a second approval (0 extra sigs)** by embedding `OPT_IN_MAGIC || chainScope` in trailing bytes of `activate` (`initData`) and `verifyFrame`, and in the 192-bit EntryPoint `nonce` key. However, this is fragile ABI/nonce smuggling that wallets cannot cleanly display, doubles calldata (`6,436` vs `3,044` bytes fresh), adds ~100k+ gas for on-chain RLP + EntryPoint hashing, couples every account to every EntryPoint/Frames revision, and **still breaks under local transport divergence**.

2. **Approach 2 — Portable Update Digest (`PortableDigestApproach2Test`):**
   - Uses a chain-independent EIP-712 domain (`BootloaderPortable`, `verifyingContract = proxy`) over `PortableUpdate(account, priorState, portableSeq, chainScope, sourceChainId, changesHash)` plus chain-independent `PortableAcceptKey` proofs.
   - Supports explicit chain allowlists (`chainAllowlistScope`) or `ANY_CHAIN_SCOPE`, atomic `[SET_SIGNERS, SET_IMPLEMENTATION]` updates, partial V1 checkpointing, and is **~2x smaller in calldata** and **~100k gas cheaper** than Approach 1.
   - **Extra approvals:** Layered alongside unchanged transports, each portable update adds 1 approval per current signer (+1 portable possession proof per new signer). Non-portable local updates require 0 extra approvals. If the bootloader and `AccountUpdates` adopt the portable digest directly for authority changes, no duplicate approval is needed on source.
   - **Comparison with ERC-8403 detached changes:** Like ERC-8403 detached lifecycle operations, `PortableUpdate` is self-contained with its own witness and replay protection so any relayer can submit it without live transport coupling, and remains opt-in per update. Unlike ERC-8403's single committed authority tree root, it atomically updates both the ordered ERC-7913 signer array and the ERC-1967 implementation while keeping local transports separate. Crucially, as ERC-8403 notes, signature-only detached changes cannot stop a leaked initial key from racing on an undeployed chain—finalized execution proofs (or Approach 3) are required for that guarantee.

3. **Approach 3 — Home-Chain State Proof (`HomeChainProofApproach3Test`):**
   - A `ZeroAuthorityFollower` starts with `signers.length == 0` so key A never holds authority on the fresh chain. `syncFromHome` enforces trusted `(homeChainId, homeAccount)`, `finalized == true`, strictly increasing `blockNumber > lastSyncedBlock`, and timestamp freshness (`<= MAX_HOME_PROOF_AGE`).
   - **Fit with nonempty initial signer requirement:** Unchanged `BootloaderFactory.create([])` reverts with `SignerLib.NoSigners()`. Using a dead `NoAuthorityVerifier` sentinel passes factory checks and denies A authority, but permanently bricks `Bootloader.executeWithSignature`. Thus a true zero-authority follower on a fresh chain requires a follower-capable factory/bootloader bootstrap (or dedicated follower proxy).
   - **Existing V1 adoption:** An existing V1 account can adopt home-chain sync *only* if a sync module was installed and configured before A was retired; otherwise `syncFromHome` reverts (`SelectorUnavailable`), and history import is required first.
   - **Proof of B alone does not establish V2:** Tested explicitly—proving only `SIGNER_STORAGE` updates `signers` to `[B]` while leaving the implementation unchanged. Reaching `V2` requires a **separate finalized proof of the ERC-1967 implementation slot** at the same block, plus destination-local codehash/compatibility resolution (`checkSigners`, `IAccountSigner`) and destination-local transport setup.

---

## 3. Sequencing Decision: Is a Portable Sequence Needed?

**Yes.** Tested in `PortableSequencingDecisionTest` by inserting a source-only `installTransport(_delegation())` between Step 1 and Step 2:

| Point in history | Source `updateNonce` | Dest `updateNonce` | Source `portableSeq` | Dest `portableSeq` | `authorityHash` matches? | `portableState` matches? |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| After Step 1 (`V1`, `[A]`) | 1 | 1 | 1 | 1 | Yes | Yes |
| After Step 1.5 (source-only transport install) | **2** | **1** | **1** | **1** | **No** (`H(V1,2,[A]) != H(V1,1,[A])`) | **Yes** (`H(V1,1,[A])`) |
| After Step 2 (`V1`, `[B]`) | 3 | 2 | 2 | 2 | No | **Yes** (`H(V1,2,[B])`) |
| After Step 3 (`V2`, `[B]`) | 4 | 3 | 3 | 3 | No | **Yes** (`H(V2,3,[B])`) |

Four test-backed conclusions:
1. **Existing `updateNonce` alone fails** (`SequenceMismatch`) as soon as source and destination perform different local transport changes.
2. **A matching `portableSeq` alone does NOT suffice when the original digest binds local state:** even with `portableSeq == 1` on both chains, Approach 1's Frames digest bound `authorityHash(V1, localNonce=2, [A])`, which fails against destination's `localNonce = 1` (`StateMismatch`).
3. **Prior-state commitment alone (`H(impl, signers)` with no sequence) is unsafe:** tested with a return to a prior signer list (`A -> B -> A`). Without a sequence number, replaying the old `A -> B` update succeeds and hijacks signers back to `[B]`. With `portableSeq`, replay reverts (`SequenceMismatch`).
4. **Atomic rotation + migration (`[SET_SIGNERS([B]), SET_IMPLEMENTATION(V2)]`):** cleanly consumes `+1` `portableSeq` per atomic portable update while advancing `AccountModular`'s `updateNonce` by `+2` (one per sub-change).

---

## 4. Adversarial & Edge-Case Outcomes

All cases are covered in `PortableAdversarialAndEdgeCasesTest` and `HomeChainProofApproach3Test`:

| Case | Approach 1 / 2 (Sig-only) | Approach 1 / 2 (Exec-proof) | Approach 3 (Home proof) | Notes / unsupported outcomes |
| --- | --- | --- | --- | --- |
| **Duplicate update** | Reverts | Reverts | Reverts (`StaleBlockNumber`) | Blocked by nonce/sequence/block monotonicity |
| **Skipped update** | Reverts (`StateMismatch` / `SequenceMismatch`) | Reverts | N/A (state sync jumps directly to latest finalized state) | History import must apply steps in order |
| **Conflicting `A -> C` from leaked key A** | **Unsupported: attacker wins first-import race** | Reverts (`MissingExecutionProof`) | Reverts (`InvalidStateProof`); A has zero authority on follower | Recorded explicitly; signature-only cannot prevent leaked-A front-running |
| **Signed but unsubmitted update** | **Applies** (recorded tradeoff) | Reverts (`MissingExecutionProof`) | Not in finalized home state | Signature-only cannot distinguish unsubmitted intents |
| **Reverted migration on source** | **Applies if target V2 is locally valid** (source-only revert invisible) | Reverts (`MissingExecutionProof`) | Not in finalized home state | Execution/state proof required to reflect source revert |
| **Committed validation update + app revert** | Succeeds | **Succeeds** (`impl == V2`, 0 source/dest payments) | **Succeeds** (`impl == V2`, 0 source/dest payments) | Update committed in `validateUserOp`; app failure does not undo it |
| **Stale / untrusted / unfinalized home state** | N/A | N/A | Reverts (`UntrustedHome`, `UnfinalizedProof`, `StaleProofTimestamp`, `StaleBlockNumber`) | Strictly enforced in `syncFromHome` |

---

## 5. Recommendations & Smallest Production Change

Ignoring backward compatibility:

- **Default for a fresh chain:** **Approach 3 (zero-authority Home-Chain Follower)** wherever a finalized state-proof / bridge verifier exists—it is the only design that removes the compromised-initial-key threat completely, skips intermediate history, and keeps calldata minimal (excluding proof bytes). Fall back to **Approach 2 (Portable Update Digest + finalized execution proof)** on chains without state proofs.
- **Default for an existing `V1` account with `A`:** **Approach 2 (Portable Update Digest, execution-proven by default with explicit opt-in signature-only fallback)**. It resumes cleanly from the matching checkpoint, survives local transport divergence, supports atomic rotation+migration, blocks return-to-prior-signer replay, and requires zero on-chain EntryPoint/Frames hashing.
- **Smallest production change needed:**
  1. **Split portable vs. local nonces in `KeyConfig` / `AccountModular`:** keep `KeyConfig.Layout.updateNonce` exclusively for portable authority changes (`setSigners`/`updateSigners` and `migrate`/`updateImplementation`), and move `installTransport`/`removeTransport` to a local `transportNonce` inside `TRANSPORTS_SLOT`. Now `updateNonce` *is* the portable sequence with zero extra shared storage slots, and `authorityHash` for portable updates never diverges across chains due to local transports.
  2. **Add one transport-independent `importPortableUpdate` path in `AccountAuth`** (shared by `Bootloader` and `AccountModular`) verifying `PortableUpdate(account, priorPortableState, portableNonce, chainScope, changes)` + optional finalized execution proof, resolving implementations locally via `checkSigners` and invoking local `activate(expectedSignerHash, localTransports)` when unactivated.
  3. **Add a follower bootstrap mode to `BootloaderFactory` / `Bootloader`** (allowing empty initial signers when bound to immutable `(homeChainId, homeAccount, stateProofVerifier)`) with `syncFromHome(signerProof, implProof, localTransports)` verifying both `SIGNER_STORAGE` and the ERC-1967 implementation slot.

---

## 6. Verification Commands & Results

- `forge test --match-path test/PortableAccountUpdates.t.sol -vv` — **19 passed, 0 failed, 0 skipped**.
- `forge test -vv` — **178 passed, 0 failed, 0 skipped** across 33 test suites (159 existing + 19 new).
- `forge fmt --check` — passed (exit 0).
- `./script/check-boundaries.sh` — passed (production contracts and ABIs unchanged).

### Limitations

- Finalized execution proofs (`MockExecutionProofVerifier`) and finalized home-chain storage proofs (`MockStateProofVerifier`) are mocked; real L1/L2 MPT/Verkle + light-client/bridge verification gas and proof calldata are excluded.
- Fresh-chain tests for Approaches 1 & 2 etch a test-only `BootloaderRecoveryProto` at `address(core)` solely to expose a recovery delegatecall entry point without modifying `src/Bootloader.sol` or altering CREATE2 addresses.
- Tests exercise single-signer ECDSA histories (`Secp256k1Verifier`); post-quantum (`SphincsVerifier`) signature sizes would proportionally increase Approach 1 and Approach 2 calldata while leaving Approach 3 unchanged.

---

## 7. Draft Comment for `kassandraoftroy/lean-account#4`

> I ran a local Foundry experiment on `leekt/Bootloader` (`2289319`) testing the 3-step history (`V1` install via ERC-4337 -> `A -> B` rotation via Frames -> `V1 -> V2` + payment via ERC-4337) across independent chains (`1` -> `8453`) on both a fresh chain and an existing `V1` account with `A`, comparing: (1) original signed history, (2) a transport-independent portable update digest, and (3) a zero-authority home-chain state-proof follower.
>
> **Key findings:**
> - **Original signed history (unmodified) fails** strict cross-chain scope checks. Explicit opt-in inside the original signed payloads can avoid a second approval (0 extra sigs), but relies on fragile calldata/nonce-key packing, doubles calldata (~6.4 KB vs ~3.0 KB fresh), adds ~100k+ gas for on-chain RLP (`sig_hash != tx_hash`) and EntryPoint v0.9 hashing, and **breaks as soon as one chain makes a local transport change**.
> - **A separate portable sequence is required.** Testing a source-only transport install between Steps 1 and 2 breaks `updateNonce` matching—and even with a matching separate sequence, original digests that bind local `authorityHash` still fail. Conversely, a prior-state commitment without a sequence allows replaying `A -> B` after returning to `[A]` (`A -> B -> A`). Keeping `updateNonce` strictly for portable authority changes (and moving local transport changes to a separate local nonce) solves this cleanly without extra shared storage slots.
> - **Proof of execution / state matters for leaked keys.** Signature-only history import (under both Approach 1 and Approach 2) allows a leaked key `A` to front-run recovery with a conflicting `A -> C` update and cannot distinguish unsubmitted or source-reverted migrations. Finalized execution proofs reject all three while still accepting a committed validation-time upgrade whose application call reverted.
> - **Home-chain proof of `[B]` alone does not establish `V2`.** Reaching `V2` requires proving the ERC-1967 implementation slot separately at the same finalized block, plus local compatibility resolution (`checkSigners`) and destination-local transport setup. Starting with zero active authority also conflicts with `BootloaderFactory`'s nonempty initial signer check unless the factory/bootloader supports a follower bootstrap mode.
>
> **Suggested defaults (clean-slate, no legacy constraints):**
> - **Fresh chains:** zero-authority home-chain follower (Approach 3) where finalized state proofs are available, falling back to execution-proven portable update digests (Approach 2).
> - **Existing `V1` accounts:** execution-proven transport-independent portable update digests (Approach 2), with opt-in signature-only fallback.
> - **Smallest contract change:** stop incrementing `updateNonce` on local transport changes (making `updateNonce` the portable sequence), add one `importPortableUpdate` path in `AccountAuth`, and add an optional zero-authority follower bootstrap mode to `BootloaderFactory` / `Bootloader`.
