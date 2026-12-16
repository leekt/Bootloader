# Cross-chain account update portability

**Question.** Can opt-in UserOp or Frames signatures that already exist authorize the same account update on another chain, with independent ordering and evidence that the update executed, without another signature from the retired key or a repeated payment?

**Answer.**

- **Ordering and execution: yes, if the destination trusts transition evidence (simulated).** Today's opt-in signatures carry the chain scope and nothing else. With an independent portable sequence and finalized evidence of each source transition, they reach V2 with `[B]` on a fresh or an existing destination. That takes no new signature from A, makes no destination payment, and holds when the source made a local transport change that the destination did not. The ordering comes from an index attestation added to the evidence. The signatures do not provide it.
- **Ordering without an attestation: prospective only.** A small change to the opt-in tag would commit to the prior portable state, adding 0 signing actions. The signed bytes then order the import, and the index attestation is no longer needed. This only helps signatures made after wallets adopt the new tag.
- **Protecting the original address from a leaked A: unsupported.** On any chain where the account at the original address still has `[A]`, a leaked A acts through the unchanged Bootloader or the account's own update path before any import runs. Evidence stops forged imports, but it does not stop A from using its own authority. Only a follower at a separate address starts with no authority, and that follower cannot reach the funds at the original address.

## Revisions tested

- Base: `leekt/Bootloader` `exp/portable-account-updates` at `d5b0a0e70dd93e3a0cb9d3da61530f6b86e7b628`. No later commits exist on the branch or on `main` (checked after `git fetch`).
- All runs use the committed `src/` at `d5b0a0e`. A separate, uncommitted factory salt-nonce change that sat in the same working tree is not part of this experiment and was excluded.
- This revision changes only:
  - `test/PortableAccountUpdates.t.sol`
  - `test/helpers/PortableHistoryBase.sol`
  - `test/helpers/PortableUpdatePrototypes.sol`
  - `test/helpers/PortableEvidence.sol` (new)
  - `test/helpers/Eip8141Hash.sol` (new)
  - `test/fixtures/eip8141-transaction-hash-vectors.json` (new, a verbatim copy of `ethereum/EIPs@7dbd3287` `assets/eip-8141/transaction-hash-vectors.json`)
  - this report
- It leaves the factory, the Bootloader, proxy address derivation and production storage unchanged.

Claim labels used below:

- **Demonstrated:** runs on the real contracts in the fixture, with no mock on the path claimed.
- **Simulated:** depends on a mock evidence verifier or on the Bootloader change below.
- **Unsupported:** a test shows the canonical contracts cannot do it.
- **Untested:** not covered.

### `vm.etch` and other state overrides

| Where | What | Why |
| --- | --- | --- |
| `PortableHistoryBase._installRecoveryBootloader` | Runs `BootloaderRecoveryProto`'s constructor at the canonical Bootloader address, with the factory as deployer, then etches the runtime. | **Simulated Bootloader change** for fresh destinations. `SELF` and `FACTORY` keep their canonical values, and `executeWithSignature` stays live. `recoverVia` delegatecalls one module fixed at construction and accepts only the three import selectors. This is the only override of production code. |
| `AccountSetup._base` (existing harness) | Deterministic CREATE2 deployer; `vm.deal(proxy, 5 ether)` before deployment. | Same addresses on every chain; pre-funds the predicted address. |
| `FrameSetup` and `PortableHistoryBase._processFrameCustomVerify` (existing harness pattern) | Secp256k1 model at the EIP-8141 verifier address; static-instruction helper; `vm.setNonce` for the frame nonce. | Models EIP-8141 execution, which the EVM in use does not implement. |
| `_deployFollower` | `vm.deal(follower, 5 ether)` | The follower is funded separately. It never touches the original funds. |

## What happened to the reviewed version

The reviewed tests passed, but several of them did not show what the report claimed. Each item below has a control or a replacement test.

1. **The `frameTxId` was wrong.** It hashed the whole transaction with the proof bytes inline. EIP-8141 at `7dbd3287` defines `tx_hash = keccak(0x06 || rlp([sig_hash, keccak(concat(keccak(proof_i)))]))`. The new `Eip8141Hash` reads any frame transaction generically. It matches all five official vectors exactly (signature hash, proof digests, witness hash and transaction hash), and it reproduces the fixture's own transaction. A's proof verifies over `sig_hash` and not over `tx_hash`. *Demonstrated.*
2. **Fresh calldata was undercounted.** It counted the inner import call: 6,436 and 3,044 bytes. The proxy actually receives the `recoverVia` wrapper: 6,564 and 3,172 bytes. Measurements now take `outer.length`.
3. **The detached "execution proof" was circular.** The mock registered detached digests as executed. The new mock records only digests that the source account itself verified, together with the state observed before and after. A detached digest is never registered.
4. **A was not actually unavailable.**
   - The detached A→B approval was signed after the Frames transaction was submitted.
   - Destination setup was signed with A during recovery.
   - Now every detached approval is signed before its source operation. A is deleted after step 2. Every check that uses A runs from a snapshot that is reverted afterwards.
5. **The forced-nonce test mutated its own history.** The slice helper aliased memory, so writing `priorUpdateNonce` also changed the shared history. Copies are now deep. Every case starts from an independent snapshot and checks that the evidence encoding is unchanged.
6. **The relaxed control never ordered anything.** It left `portableSeq` at 1. That is now asserted, and the control is labeled diagnostic.
7. **The caller chose the security policy.**
   - `importOriginalHistory` and `importPortableUpdates` took `requireExecutionProof`, the verifier address, the nonce policy and the local transports as call arguments.
   - `recoverVia(address module, bytes)` delegatecalled any module the caller named.
   - Any caller could therefore skip evidence, or run arbitrary code in a fresh account.
   - The policy, home account, verifiers, checkpoint and sequencing unit are now immutables of the module that the destination installs. `recoverVia` takes no module address.
8. **"Recovery" by the follower happened at a different address.** It never controlled the original funds. It is now a separate authority-sync control (see section 3).
9. **The etched prototype hid that A stays live.** It replaced the Bootloader without `executeWithSignature`, which hid that A remains live on a fresh destination. The new simulation keeps the canonical Bootloader functions (see section 5).

## Source history

There is one history on chain 1, plus a baseline that omits the transport change. Every destination case starts from its own snapshot. *Demonstrated* on real contracts, with EIP-8141 modeled as described above.

1. ERC-4337 first use installs V1 with `[A]` and the ERC-4337 and Frames transports.
2. Divergent run only: a source-only `installTransport(delegation)`. The source `updateNonce` becomes 2; the portable state is unchanged.
3. Frames transaction: A rotates to `[B]` with B's possession proof. A is then discarded.
4. A UserOp from B migrates V1 → V2 inside validation (`BL01`) and pays 0.1 ETH once. The logs show `ImplementationUpdated` before the payment, and the EntryPoint nonce for the opt-in key is consumed.

Final source state: V2, `[B]`, `updateNonce` 3 (baseline) or 4 (divergent), one payment.

Signing actions, counted by the fixture (`testSourceHistoryAndSigningActions`):

| | Count |
| --- | ---: |
| Source operations: A's install approval, A's UserOp, B's possession proof, A's Frames proof, B's UserOp | 5 |
| Source-only transport change (divergent run) | +1 (local; not portable) |
| Detached approvals: A for step 1, A for step 2, B's portable possession proof, B for step 3 | +4 |
| Prospective ordered tag | +0 (same 5 operations, different signed bytes) |
| Home-state sync | +0 |

## 1. Comparison on one history

`OriginalHistoryComparisonTest`. Destinations are a fresh account at the original address or an existing V1 with `[A]` at `updateNonce` 1.

| Case | Result | Label |
| --- | --- | --- |
| Original payload, no consent bytes | `MissingCrossChainScope` (existing and fresh). The unchanged Bootloader also rejects the source install approval (`InvalidSignature`), because its digest binds chain 1. | Demonstrated |
| Strict equality of local nonces | `SequenceMismatch` on the divergent history: the source signed `priorUpdateNonce` 2 and the destination is at 1. Recovers on the baseline. | Simulated (evidence) |
| Relaxed equality (**diagnostic control**) | V2 and `[B]` recovered. Destination `updateNonce` 3, source 4, `portableSeq` **1**. Nothing orders the import. | Simulated |
| Malformed context: `priorUpdateNonce` overwritten with the destination nonce | `StateMismatch`: the recomputed digest no longer matches what the source verified. Separate test. | Demonstrated |
| **Opt-in originals + independent portable sequence + finalized transition evidence** | Recovers on existing and fresh destinations, on both the divergent and the baseline histories. Digests are recomputed from the exact source context. Continuity is checked against the prior portable state and the sequence. `portableSeq` 3, destination `updateNonce` 3, source 4. | Simulated (evidence + index attestation; Bootloader change on fresh) |
| Today's opt-in tag after a return to a previous signer list (A→B→A, then replay A→B) | Replay **succeeds** under signatures-only and relaxed evidence. Blocked by the index attestation (`SequenceMismatch`) and by strict local equality (`SequenceMismatch`, only because the local nonce moved). | Simulated |
| **Prospective ordered tag** (`orderedScope(scope, priorPortableState)`) | Recovers on existing and fresh destinations without an index attestation. Rejects today's tag, rejects ordered tags under the indexed policy, and blocks the same replay (`MissingCrossChainScope`). | Simulated (evidence) |
| Chain allowlist `[1, 8453]` | Recovers on 8453 (original and detached). `MissingCrossChainScope` on chain 10. | Simulated |
| Tampered digest / non-designated change | `DigestMismatch` / `NonDesignatedUpdate` | Demonstrated |

Today's payload binds the chain scope and nothing else, so ordering has to come from outside the signatures. The smallest change that moves it into the signatures is the ordered tag, tested separately above.

## 2. Detached approvals and execution evidence

`DetachedEvidenceTest`.

**What is signed.**

- **Original path:** the digest that the source account itself verified:
  - the Bootloader `Execute` digest for the install
  - EIP-8141 `sig_hash` for the Frames rotation
  - the EntryPoint v0.9 `userOpHash` and `validationUpdateHash` for `BL01`

  The opt-in tag `PORT || scope` is inside those bytes: as a suffix on `activate` initData, as a suffix on `verifyFrame` calldata, or in the EntryPoint nonce key.
- **Detached path:** `PortableUpdate(account, H(impl, seq, signers), seq, chainScope, sourceChainId, changesHash)` under a chain-independent EIP-712 domain, plus `PortableAcceptKey` from each incoming signer.

**What is observed (simulated).** The publisher records an operation after the fixture has checked that it committed on chain 1. The record is keyed by the digest the source verified and holds the source state before and after: implementation, `updateNonce` and signer list. Rotation and migration are derived from those two states. Detached digests are never recorded, and the importer cannot write to the mock.

**What is trusted in addition, labeled.**

- **Index attestation:** the publisher numbers each portable batch and change on the source account. The mock enforces three things: records chain (each prior configuration equals the last result), nonce gaps contain no portable change, and genesis is `updateNonce` 0. Completeness of the stream is the publisher's word, not a proof.
- **Home state:** a finalized snapshot of the signer storage (list and `updateNonce`), the ERC-1967 slot and the implementation code hash at one height, plus that chain's latest finalized height.

**Detached import.** The unsigned `originalDigest` hint only selects a record. The observed transition must equal the signed changes: prior configuration, rotation and migration flags, and resulting configuration. The record's ordinal must also equal the portable sequence.

| Case | Indexed evidence | Signatures only | Label |
| --- | --- | --- | --- |
| Detached digest used as its own hint | `MissingExecutionProof` (nothing is recorded under it) | n/a | Simulated |
| A different committed record as the hint | `StateMismatch` | n/a | Simulated |
| Correct hint, fresh and existing | Recovers. `portableSeq` 3, `updateNonce` 3. Local transports only (`TransportFrames` not installed). | n/a | Simulated |
| Signed but unsubmitted A→C (detached and Frames) | `MissingExecutionProof` for both | **Applies** | Simulated |
| Migration whose initializer reverts (AA23, never included) | `MissingExecutionProof` for both | **Applies** | Simulated |
| Update committed in validation, application reverted | Recovers with 0 payments on both chains: original, detached and home sync | n/a | Simulated |

## 3. Recovery at the original address

`AddressAndHomeSyncTest` and `_assertRecovered`.

Every supported recovery checks:

- the ordered signers `[B]`
- the ERC-1967 implementation V2
- that A's signed update fails (`InvalidSignature`) and A's UserOp fails (`AA24`), in a snapshot
- one source payment on the success path, and zero destination payments
- a fresh destination UserOp from B that spends 1 ETH

At the original address, the test also checks that the proxy address equals the source proxy and that it held the pre-funded 5 ETH before deployment.

| Case | Result | Label |
| --- | --- | --- |
| Fresh destination: the canonical factory deploys `[A]` at the pre-funded address, then imports original or detached history, or syncs home state, through the simulated Bootloader entry | Same proxy, V2, `[B]`, original funds spent by B | Simulated (Bootloader change, evidence) |
| Zero-authority follower at the original address | **Unsupported.** The address commits to `[A]`. `create([])` and `getAddress([])` revert with `NoSigners`. A sentinel signer gives a different address and permanently blocks the Bootloader. | Demonstrated |
| Follower (separate-address authority-sync control) | Two successive syncs (`[B]`, then V2). The original address keeps 5 ETH and no code. | Simulated (state proof) |
| Existing V1 with a module preconfigured while A was live | Two successive home syncs (`[B]` at block 2, V2 at block 3). Sync is repeatable, not one-time. | Simulated |
| Existing V1 without a module | `SelectorUnavailable`. Installing one after A is retired would need A. | Demonstrated |
| Signer-only evidence | Moves the signers and leaves V1. A later proof that covers the implementation reaches V2. On the follower, signers alone leave no usable implementation. | Simulated |
| Stale, untrusted, unfinalized or superseded home state; tampered signers; expired timestamp | `StaleBlockNumber`, `UntrustedHome`, `UnfinalizedProof`, `InvalidStateProof`, `StaleProofTimestamp` | Simulated |

## 4. Sequencing unit

`PortableSequencingTest`. The step-2 Frames transaction carries rotation and migration atomically, so the source has `updateNonce` 3.

| Counting | `portableSeq` after the batch | Next update B→C must sign | Wrong value |
| --- | ---: | ---: | --- |
| Per batch | 2 | 2 | 3 → `SequenceMismatch` |
| Per change | 3 | 3 | 2 → `SequenceMismatch` |

Per-change counting equals `updateNonce` only if no local change intervenes. With the source-only transport change, the source `updateNonce` is 4 while the per-change portable count is 3. So `updateNonce` cannot be reused as the portable sequence unless transport installs stop incrementing it. If they do stop, per-change counting matches the counter that `AccountUpdates` already keeps.

A return to a previous signer list (A→B→A) replays the old A→B when approvals commit only to the prior configuration. A sequence blocks the replay.

## 5. Duplicates, conflicts and a leaked A

`PortableAdversarialTest`.

| Case | Result | Label |
| --- | --- | --- |
| Skipped update, duplicate update, mixing original and detached for the same step | `StateMismatch` / `SequenceMismatch`. Original and detached share one sequence and one evidence index. | Simulated |
| A destination that changed its own portable state while A was live | `StateMismatch` for both import forms | Simulated |
| Leaked A forges A→C, signatures only | Applies A→C. The real history then fails (`SequenceMismatch`). | Demonstrated |
| Leaked A forges A→C, indexed evidence | `MissingExecutionProof`. With a real record as the hint: `StateMismatch`. The real history then recovers. | Simulated |
| Leaked A against the follower | Fake signers fail with `InvalidStateProof`. A never has authority there. | Simulated |
| **Leaked A on a fresh destination** (indexed or home policy) | A calls `executeWithSignature` on the unchanged Bootloader: rotate to C, migrate to V1 without a recovery route. Recovery then has no entry point (`SelectorUnavailable`), and C spends the original funds. | **Unsupported** (demonstrated that it fails) |
| **Leaked A on an existing destination** | A rotates locally, and the import fails with `StateMismatch`. A home sync overrides the rotation, but A can first remove the module (`SelectorUnavailable`). | **Unsupported** (demonstrated that it fails) |

Untested: post-quantum signer sizes, multi-signer thresholds, real receipt and storage proofs, and more than one portable change per source block.

## 6. Measurements

`PortableMeasurementTest`, divergent history. "Bytes" are exactly what the proxy receives; fresh imports include the `recoverVia` wrapper. Calldata gas uses EIP-2028 (16 per nonzero byte, 4 per zero byte).

- "Mock lookup" is the gas of the mock's storage reads. It is **not** an estimate of real proof verification.
- **Real proof cost is unknown and not measured.** That covers receipt or storage inclusion proofs, consensus or bridge verification, and their calldata.

| Path | Destination | Bytes | Calldata gas | Execution gas | Mock lookup | Excl. mock | Proxy SSTOREs (unique slots) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 opt-in originals, indexed | fresh | 6,084 | 41,880 | 743,938 | 46,713 | 697,225 | 26 (21) |
| A1 opt-in originals, indexed | existing V1 | 4,196 | 28,964 | 295,899 | 31,977 | 263,922 | 8 (6) |
| A1 ordered tag (prospective) | fresh | 6,084 | 41,880 | 742,238 | 46,714 | 695,524 | 26 (21) |
| A1 ordered tag (prospective) | existing V1 | 4,196 | 28,940 | 296,411 | 31,978 | 264,433 | 8 (6) |
| A2 detached, indexed | fresh | 2,692 | 19,828 | 605,654 | 46,556 | 559,098 | 26 (21) |
| A2 detached, indexed | existing V1 | 1,892 | 13,976 | 187,167 | 31,862 | 155,305 | 8 (6) |
| A3 home sync, signers only | existing V1 | 516 | 3,036 | 102,036 | 15,052 | 86,984 | 5 (5) |
| A3 home sync, signers + implementation | existing V1 | 516 | 3,672 | 121,135 | 15,052 | 106,083 | 7 (6) |
| A3 home sync, signers + implementation | fresh, original address | 612 | 4,128 | 461,937 | 15,052 | 446,885 | 21 (20) |
| A3 follower (control, separate address) | separate | 516 | 3,672 | 520,083 | 15,052 | 505,031 | 21 (20) |

Deployment, measured separately:

| Deployment | Gas |
| --- | ---: |
| Fresh proxy through the canonical factory | 186,773 |
| Follower logic and proxy | 558,060 |
| Prototype recovery module | 4,896,644 |

The recovery module is deployed **per account per chain**, because it fixes the home account as an immutable.

The reviewed fixture's figures (6,564 and 3,172 bytes on fresh destinations) are not directly comparable. They came from the baseline history, and from an import ABI that carried policy flags, a verifier address and transports in calldata.

## 7. Recommendations

**Fresh accounts (not yet deployed on the destination):**

- **Default: home-state sync at the original address.**
  - It needs a Bootloader recovery entry fixed to one module. That entry is simulated here.
  - It needs evidence covering both signers and implementation.
  - It costs 0 extra signing actions and has the smallest calldata.
  - It skips intermediate history.
- **Fallback where no finalized state proof exists: detached updates** with finalized transition evidence and a per-change portable sequence.
- **Both apply only to a planned rotation.** If A may have leaked, neither protects the original address. Address derivation commits to `[A]`, and the unchanged Bootloader gives A authority until recovery lands.
- A follower at a separate address protects new funds but not the original ones.

**Existing accounts:**

- **Default: install the sync module while A is still trusted** (for example at activation). Then sync home state, repeatably, with signers and implementation proven together.
- **Without a module, nothing can be adopted after A is retired.**
- **Fallback where no finalized state proof exists: detached updates** with transition evidence and a per-change portable sequence.
- **Reuse opt-in originals only where the wallet already signed opt-in bytes.**
  - They need 0 extra signing actions, but about 2.2 times the calldata, plus EntryPoint and Frames hashing on chain.
  - They need an index attestation until the ordered tag is adopted.

**Smallest production changes these results point to (not made here):**

1. A Bootloader recovery entry with an immutable module and a fixed selector set.
2. A separate counter for local transport changes, so that `updateNonce` counts only portable changes. Reusing it as the portable sequence requires this.
3. If original-signature reuse is pursued: the ordered opt-in tag.

## Verification

- `forge test --match-path test/PortableAccountUpdates.t.sol -vv`: **32 passed**, 0 failed (reviewed: 19, plus 5 controls run separately).
- `forge test -vv`: **191 passed**, 0 failed, across 35 suites (159 existing + 32 portable; reviewed: 178).
- `forge fmt --check`: passed.
- `./script/check-boundaries.sh`: passed.
