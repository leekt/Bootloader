#!/usr/bin/env bash
# Check transitive compilation inputs, inherited methods and the Bootloader's exact ABI.
set -euo pipefail
cd "$(dirname "$0")/.."
forge build --offline -q
check_unit() {
  local artifact="out/$1.sol/$2.json"
  jq -e --arg sources "$3" --arg methods "$4" '
    (all(.metadata.sources | keys[]; test($sources) | not)) and
    (all(.methodIdentifiers | keys[]; test($methods) | not))
  ' "$artifact" >/dev/null || { echo "Unexpected dependency or selector in $2" >&2; exit 1; }
}
frames='[Ff]rame'
aa='account-abstraction|EntryPoint|ERC4337Utils|BatchExecutionLib|TransientAuthLib'
batch_logic='BatchExecution|BatchTransport|/draft-ERC7821\.sol'
batch="ERC7821|$batch_logic"
schemes='SlotDerivation\.sol|src/examples/Verifiers\.sol|/lean-account/src/|/lean-sphincs/|/ECDSA\.sol|/SignatureChecker\.sol'
methods='ecdsaVerifier|oneTime|isRetired|sphincsVerifier|verifierSetHash|signer\('
manager_methods='delegationNonce|delegationHash|supportsDelegationMode|disableDelegation|enableDelegation'
delegation="redeemDelegations|$manager_methods"
management='installTransport|removeTransport|setTransportExecutor|transportExecutor|activate|transportFor|executorFor'
transport_methods="validateUserOp|entryPoint|senderCreator|[Ff]rame|executeFromExecutor|executionHash|$delegation|$management|isValidSignature|executeWithAction|executeWithSignature"
batch_methods='^execute\(|supportsExecutionMode'
for unit in Bootloader BootloaderFactory Deploy; do
  file=$unit
  if [[ "$unit" == Deploy ]]; then file=Deploy.s; fi
  # Only the ERC-7821 ABI and update encoding belong in the canonical deployment.
  forbidden="$methods|$transport_methods"
  if [[ "$unit" != Bootloader ]]; then forbidden="$forbidden|$batch_methods"; fi
  check_unit "$file" "$unit" "$frames|$aa|$batch_logic|$schemes|src/examples/|ERC7710" "$forbidden"
done
# Target-specific readiness and authority checks stay out of canonical deployment.
for unit in Bootloader BootloaderFactory; do
  check_unit "$unit" "$unit" 'IERC1822|UUPSUpgradeable|IERC165|ERC165Checker|IAccountSigner|EstimateVerifier' \
    'proxiableUUID|authorityHash|initialAuthority|supportsInterface'
done
# Every source outside src/examples must belong to the factory's dependency tree.
diff -u \
  <(jq -r '.metadata.sources | keys[] | select(startswith("src/"))' out/BootloaderFactory.sol/BootloaderFactory.json) \
  <(find src -type f \( -name '*.sol' -o -name '*.yul' \) ! -path 'src/examples/*' | LC_ALL=C sort)
check_unit AccountUpdates AccountUpdates "$frames|$aa|$batch|$schemes" "$methods|$transport_methods|$batch_methods"
check_unit AccountModular AccountModular "$frames|$aa|$schemes|src/examples/transports/|TransportConfigs" "$frames|$methods|$delegation|executeFromExecutor|entryPoint|validateUserOp|isValidSignature"
# AccountModular is the only UUPS target. The delegate inherits the selector but must reject it.
implementations=$(jq -r '
  select((.bytecode.object | length) > 2 and .methodIdentifiers["proxiableUUID()"] != null)
  | .metadata.settings.compilationTarget | to_entries[]
  | select(.key | startswith("src/")) | [.key, .value] | @tsv
' out/*.sol/*.json | while read -r source contract; do
  if [[ -f "$source" ]]; then echo "$contract"; fi
done)
[[ "$(echo "$implementations" | LC_ALL=C sort)" == $'Account7702\nAccountModular' ]] || {
  echo "Unexpected proxiableUUID selectors: $implementations" >&2
  exit 1
}
forge test --offline --match-contract '^SponsoredSetupTest$' --match-test '^testDelegateCannotActAsProxyImplementation\(\)$' --json \
  | jq -e '[.[].test_results[].status] == ["Success"]' >/dev/null
# Pin the portable actions and ERC-7821 entry points on both sides of a switch.
common='{
  "checkSigners((address,bytes)[])":"76429de9",
  "migrate(address,bytes)":"c3fbb6fd",
  "setSigners((address,bytes)[],bytes[])":"5c7ba10f",
  "signers()":"46f0975a",
  "updateNonce()":"0feca68a"
}'
portable=$(jq -cn --argjson common "$common" '$common + {
  "execute(bytes32,bytes)":"e9ae5c53",
  "supportsExecutionMode(bytes32)":"d03c7914"
}')
jq -e --argjson portable "$portable" '.methodIdentifiers == $portable' \
  out/IPortableAccount.sol/IPortableAccount.json >/dev/null
# Selectors do not include return types. Pin the portable read ABI on both sides of a switch.
for unit in Bootloader AccountModular; do
  jq -e '
    any(.abi[]; .name == "execute" and .stateMutability == "payable" and .outputs == []) and
    any(.abi[]; .name == "supportsExecutionMode" and .stateMutability == "pure"
      and [.outputs[].type] == ["bool"]) and
    any(.abi[]; .name == "signers" and .stateMutability == "view"
      and [.outputs[].type] == ["tuple[]"]
      and [.outputs[0].components[].type] == ["address", "bytes"]) and
    any(.abi[]; .name == "updateNonce" and .stateMutability == "view"
      and [.outputs[].type] == ["uint256"]) and
    any(.abi[]; .name == "checkSigners" and .stateMutability == "view"
      and [.outputs[].type] == ["bytes32"])
  ' "out/$unit.sol/$unit.json" >/dev/null
done
jq -e --argjson portable "$portable" '
  .methodIdentifiers == ($portable + {
    "initializeBootloader((address,bytes)[])":"f230edee"
  }) and all(.abi[]; .type != "fallback" and .type != "receive")
' out/Bootloader.sol/Bootloader.json >/dev/null
updates=$(jq -cn --argjson common "$common" '$common + {
  "authorityHash()":"cc882ff2",
  "executeUpdates(uint256,bytes[])":"e5456318",
  "keyProofHash(bytes32,uint256)":"fb29964a",
  "proxiableUUID()":"52d1902d",
  "signerHash()":"1eab0ead",
  "supportsInterface(bytes4)":"01ffc9a7",
  "updateImplementation(address,bytes)":"b69cbd4c",
  "updateSigners((address,bytes)[],bytes[])":"b904b653"
}')
jq -e --argjson updates "$updates" '.methodIdentifiers == $updates' out/AccountUpdates.sol/AccountUpdates.json >/dev/null
jq -e --argjson updates "$updates" --argjson portable "$portable" '
  .methodIdentifiers == ($updates + $portable + {
    "activate(bytes32,(address,bytes4[],address)[])":"5403e36c",
    "executorFor(address)":"76115692",
    "implementation()":"5c60da1b",
    "initialAuthority()":"bcb635fe",
    "installTransport((address,bytes4[],address))":"51235b34",
    "removeTransport(address)":"353876a9",
    "setTransportExecutor(address,address)":"bc949c4c",
    "signedUpdateHash(address,bytes[],(address,uint256,bytes)[],uint256)":"4722d590",
    "transport(address)":"fb5c74b6",
    "transportExecutor(address)":"96a9e9b5",
    "transportFor(bytes4)":"ae05e212"
  })
' out/AccountModular.sol/AccountModular.json >/dev/null
jq -e --slurpfile modular out/AccountModular.sol/AccountModular.json '
  .methodIdentifiers == ($modular[0].methodIdentifiers + {
    "initialize4337((address,bytes)[])":"77899d87",
    "initializeSponsored4337((address,bytes)[],bytes)":"de10cfd6",
    "sponsoredSetupHash(address,(address,bytes)[])":"51d6e661"
  }) and all(.abi[] | select(.name == "proxiableUUID" or .name == "checkSigners"); .stateMutability == "pure")
' out/Account7702.sol/Account7702.json >/dev/null

# Only ERC-4337 handles execute. The external ERC-7710 manager uses executeFromExecutor.
module_sources="$schemes|src/(examples/(AccountModular|AccountUpdates)|Bootloader|auth/(KeyConfig|AccountAuth))"
module_methods="$management|proxiableUUID|migrate|setSigner|checkSigners|updateImplementation|updateSigners|executeUpdates|executeWithSignature|signers?\(|authorityHash"
check_unit Transport1271 Transport1271 "$module_sources|$frames|$aa|$batch|Transport4337|Transport7710|DelegationManager" "$module_methods|$frames|$delegation|^execute"
check_unit Transport4337 Transport4337 "$module_sources|$frames|Transport7710|Transport1271|EstimateVerifier" "$module_methods|$frames|$delegation"
check_unit Transport7710 Transport7710 "$module_sources|$frames|$aa|Transport4337|DelegationManager|lib/delegation-framework/" "$module_methods|$frames|$manager_methods|validateUserOp|entryPoint|isValidSignature"
check_unit TransportFrames TransportFrames "$module_sources|$aa|$batch|/Frame(Claims|Code)\.sol|Transport7710" "$module_methods|$delegation|validateUserOp|entryPoint|frameClaim"
jq -e '
  .methodIdentifiers == {
    "frameLogic()": "735539de",
    "verifyFrame(bytes32)": "7c2d30d0"
  } and (all(.abi[]; .type != "fallback" and .type != "receive"))
' out/TransportFrames.sol/TransportFrames.json >/dev/null
jq -e '
  .methodIdentifiers == {"isValidSignature(bytes32,bytes)": "1626ba7e"} and
  (all(.abi[]; .type != "fallback" and .type != "receive")) and
  (all(.abi[] | select(.type == "function"); .stateMutability == "view"))
' out/Transport1271.sol/Transport1271.json >/dev/null
for module in Transport4337 Transport7710; do
  jq -e 'all(.abi[]; .type != "fallback" and .type != "receive")' "out/$module.sol/$module.json" >/dev/null
done
# An installed route must never be shadowed by a native function on the router.
reserved=$(sed -n '/function _reserved(/,/^    }/p' src/examples/AccountModular.sol)
while read -r method; do
  [[ "$reserved" == *"this.$method.selector"* ]] || {
    echo "Missing reserved router selector for $method" >&2
    exit 1
  }
done < <(jq -r '.abi[] | select(.type == "function") | .name' out/AccountModular.sol/AccountModular.json)
delegated=$(sed -n '/function _reserved(/,/^    }/p' src/examples/Account7702.sol)
[[ "$delegated" == *'super._reserved(s)'* ]]
for method in initialize4337 initializeSponsored4337 sponsoredSetupHash; do
  [[ "$delegated" == *"this.$method.selector"* ]] || { echo "Missing reserved delegate selector for $method" >&2; exit 1; }
done
check_unit FactoryAdapters Factory4337 "$frames|$schemes|$batch_logic" "$frames|$methods|$batch_methods"
for verifier in Secp256k1Verifier SphincsVerifier AllOfVerifier; do
  check_unit Verifiers "$verifier" "$frames" "$frames"
done
check_unit FrameClaims FrameClaims "$module_sources|$aa|$batch|/FrameCode\.sol" '^$'
# The only checker method visible to the Bootloader is read-only and takes the explicit digest.
for contract in Bootloader.sol/IUpdateClaims FrameClaims.sol/FrameClaims; do
  jq -e '.methodIdentifiers["checkClaims((address,bytes)[],bytes32)"] == "7170513f"
    and any(.abi[]; .name == "checkClaims" and .stateMutability == "view" and .outputs == [])' \
    "out/$contract.json" >/dev/null
done
jq -e '.methodIdentifiers | length == 1' out/Bootloader.sol/IUpdateClaims.json >/dev/null
create='{
  "createAndMigrateWithSig((address,bytes)[],uint256,bytes[],bytes)":"afc36a41",
  "createAndMigrateWithClaim((address,bytes)[],uint256,bytes[])":"9cf2df6d"
}'
jq -e --argjson create "$create" '
  .methodIdentifiers == ($create + {
    "bootloader()":"f796dee6",
    "getAddress((address,bytes)[],uint256)":"8ddbe1b0",
    "create((address,bytes)[],uint256)":"a5920159"
  }) and all(.abi[]; .type != "fallback" and .type != "receive")
' out/BootloaderFactory.sol/BootloaderFactory.json >/dev/null
for adapter in FactoryAdapters.sol/Factory4337 FactoryFrames.sol/FactoryFrames; do
  jq -e --argjson create "$create" '
    .methodIdentifiers == ($create + {"factory()":"c45a0155"})
  ' "out/$adapter.json" >/dev/null
done
jq -e '.methodIdentifiers == {
    "entryPoint()":"b0d691fe",
    "execute(bytes32,bytes)":"e9ae5c53",
    "executionHash(bytes32)":"38ef00df",
    "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)":"19822f7c",
    "validationUpdateHash(bytes32,bytes)":"6a6775c3"
}' out/Transport4337.sol/Transport4337.json >/dev/null
jq -e '
  .methodIdentifiers == {
    "redeemDelegations(bytes[],bytes32[],bytes[])":"cef6d209",
    "executeFromExecutor(bytes32,bytes)":"d691c964"
  } and
  any(.abi[]; .name == "redeemDelegations" and .stateMutability == "nonpayable" and .outputs == []) and
  any(.abi[]; .name == "executeFromExecutor" and .stateMutability == "payable" and [.outputs[].type] == ["bytes[]"])
' out/Transport7710.sol/Transport7710.json >/dev/null
echo "Passed the Bootloader, modular account, transport, verifier and factory boundary checks."
