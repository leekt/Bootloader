#!/usr/bin/env bash
# Write test/fixtures/home-proofs.json: two home blocks where the account's signer root changes.
# Usage: script/home-proof-fixture.sh <account> <root1> <root2>
set -euo pipefail
cd "$(dirname "$0")/.."
account=$1
roots=("$2" "$3")
slot=0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b03
port=$((20000 + RANDOM % 20000))
anvil --port "$port" --chain-id 1 --silent &
anvil_pid=$!
trap 'kill $anvil_pid' EXIT
rpc="http://127.0.0.1:$port"
for _ in $(seq 50); do cast chain-id --rpc-url "$rpc" >/dev/null 2>&1 && break; sleep 0.1; done
cast rpc --rpc-url "$rpc" anvil_setCode "$account" 0x00 >/dev/null
for neighbour in 0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b00 \
  0x5c08e982f7811d8b28e0836222868ad6f68ac86c2eb628c4952fc30085a29b01; do
  cast rpc --rpc-url "$rpc" anvil_setStorageAt "$account" "$neighbour" "$(cast to-uint256 1)" >/dev/null
done
cast send --rpc-url "$rpc" --unlocked --from 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 \
  0x70997970C51812dc3A010C7d01b50e0d17dc79C8 --value 1ether >/dev/null
blocks=()
for root in "${roots[@]}"; do
  cast rpc --rpc-url "$rpc" anvil_setStorageAt "$account" "$slot" "$root" >/dev/null
  cast rpc --rpc-url "$rpc" evm_mine >/dev/null
  number=$(cast block-number --rpc-url "$rpc")
  header=$(cast block "$number" --raw --rpc-url "$rpc")
  hash=$(cast block "$number" --field hash --rpc-url "$rpc")
  [[ "$(cast keccak "$header")" == "$hash" ]] || { echo "header does not hash to block $number" >&2; exit 1; }
  proof=$(cast proof "$account" "$slot" --block "$number" --rpc-url "$rpc" --json)
  blocks+=("$(jq -c --arg n "$number" --arg h "$hash" --arg header "$header" --arg root "$root" '{
    number: ($n | tonumber), hash: $h, header: $header, root: $root,
    accountProof: .data.accountProof, storageProof: .data.storageProof[0].proof
  }' <<<"$proof")")
done
printf '%s\n' "${blocks[@]}" | jq -s --arg account "$account" --arg slot "$slot" \
  '{account: $account, slot: $slot, blocks: .}' >test/fixtures/home-proofs.json
echo "Wrote test/fixtures/home-proofs.json"
