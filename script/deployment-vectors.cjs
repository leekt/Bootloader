// Run from the repository root after forge build. No RPC or private material is needed.
const { readFileSync } = require("node:fs");
const {
  AbiCoder, Interface, TypedDataEncoder, Wallet, ZeroHash, concat, dataSlice, encodeRlp, getCreateAddress,
  getCreate2Address, hexlify, keccak256, toBeArray, toBeHex, zeroPadValue
} = require("ethers");
const abi = AbiCoder.defaultAbiCoder();
const artifact = (name, file = name) => require("../out/" + file + ".sol/" + name + ".json");
const deployer = "0x4e59b44847b379578588920cA78FbF26c0B4956C";
const salt = ZeroHash;
const deploy = (code, from = deployer, s = salt) => getCreate2Address(from, s, keccak256(code));
const child = from => getCreateAddress({ from, nonce: 1 });
const contract = (name, args = [], file) => deploy(concat([
  artifact(name, file).bytecode.object, abi.encode(args.map(() => "address"), args)
]));
const factory = contract("BootloaderFactory");
const bootloader = child(factory);
const boot = new Interface(artifact("Bootloader").abi);
const entryPoint = "0x433709009B8330FDa32311DF1C2AFA402eD8D009";
const senderCreator = child(entryPoint);
const ecdsa = contract("Secp256k1Verifier", [], "Verifiers");
const sphincs = contract("SphincsVerifier", [], "Verifiers");
const primitive = child(sphincs);
const modular = contract("AccountModular");
const transport4337 = contract("Transport4337");
const account7702 = contract("Account7702", [transport4337]);
// The external singleton uses MetaMask's published salt and initcode, not the local zero salt.
const { transactions } = require("../lib/delegation-framework/broadcast/DeployDelegationFramework.s.sol/1/run-latest.json");
const { transaction: { to, input } } = transactions.find(t => t.contractName === "DelegationManager");
const delegationManager = deploy(dataSlice(input, 32), to, dataSlice(input, 0, 32));
const frameCode = readFileSync("test/fixtures/FrameCode.sol", "utf8");
const yul = name => deploy("0x" + frameCode.match(new RegExp(name + '\\s*=\\s*hex"([0-9a-f]+)"'))[1]);
const frameHelper = yul("FRAME_HELPER");
const sphincsProof = yul("LEAN_SPHINCS_PROOF");
const frameClaims = contract("FrameClaims", [frameHelper, sphincsProof, ecdsa, sphincs]);
const signers = "tuple(address verifier,bytes key)[]";
const owner = new Wallet(toBeHex(0xa11ce, 32)).address;
const initial = [[ecdsa, owner]];
const eoa = new Wallet(toBeHex(0xe0a, 32)).address;
const sponsoredSetupHash = TypedDataEncoder.hash(
  { name: "LeanAccount", version: "1", chainId: 31337, verifyingContract: eoa },
  {
    Initialize4337: [{ name: "implementation", type: "address" }, { name: "signers", type: "Signer[]" }],
    Signer: [{ name: "verifier", type: "address" }, { name: "key", type: "bytes" }]
  },
  { implementation: account7702, signers: initial.map(([verifier, key]) => ({ verifier, key })) }
);
// Public encoding fixture. No signature is implied by the 36 example bytes.
const pq = [[sphincs, "0x" + "11".repeat(36)]];
const hybrid = [...initial, ...pq];
const proxyInit = concat([artifact("ERC1967Proxy").bytecode.object, abi.encode(["address", "bytes"], [bootloader, "0x"])]);
function predict(list, nonce = 0) {
  const accountSalt = keccak256(abi.encode([signers, "uint256"], [list, nonce]));
  return deploy(proxyInit, factory, accountSalt);
}
const proxy = predict(initial);
const signerHash = keccak256(abi.encode([signers], [initial]));
const state = keccak256(abi.encode(["address", "uint256", signers], [modular, 1, initial]));
// Independent ERC-7821 relay vector after installation. Retain the signer and authorize two calls.
const updateDigest = TypedDataEncoder.hash(
  { name: "Bootloader", version: "1", chainId: 31337, verifyingContract: proxy },
  {
    SignedUpdate: [
      { name: "state", type: "bytes32" }, { name: "route", type: "address" },
      { name: "updates", type: "bytes[]" }, { name: "calls", type: "Call[]" },
      { name: "deadline", type: "uint256" }
    ],
    Call: [
      { name: "target", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }
    ]
  },
  {
    state, route: owner, updates: [boot.encodeFunctionData("setSigners", [initial, ["0x"]])],
    calls: [{ target: owner, value: 1, data: "0x" }, { target: owner, value: 2, data: "0x1234" }],
    deadline: 2n ** 48n - 1n
  }
);
const verify = new Interface(artifact("TransportFrames").abi).encodeFunctionData("verifyFrame", [state]);
const read = new Interface(artifact("AccountModular").abi).encodeFunctionData("signerHash");
const n = value => hexlify(toBeArray(value));
const header = (mode, flags, to, execution, storage) => [n(mode), n(flags), to, [n(execution), n(storage)], "0x"];
const frames = [
  [...header(3, 0, "0x00000000000000000000000000000000000081a1", 6000, 0), [concat([zeroPadValue(owner, 32), ZeroHash]), n(65)]],
  [...header(1, 3, proxy, 90000, 0), verify],
  [...header(2, 0, proxy, 300000, 500000), read]
];
const tx = encodeRlp([n(31337), [], n(1), proxy, frames, [n(2n * 10n ** 18n), n(10n ** 9n)], []]);
console.log(JSON.stringify({
  deployer, salt, factory, bootloader, ecdsa, sphincs, primitive, initial, signerHash, proxy, proxyNonce7: predict(initial, 7),
  entryPoint, senderCreator, modular, updateDigest,
  transport4337, account7702, eoa, sponsoredSetupHash, transport7710: contract("Transport7710"),
  transport1271: contract("Transport1271"), delegationManager,
  transportFrames: contract("TransportFrames", [frameClaims]), frameHelper, sphincsProof, frameClaims,
  adapter4337: contract("Factory4337", [factory, senderCreator], "FactoryAdapters"),
  adapterFrames: contract("FactoryFrames", [factory]),
  frameSigHash: keccak256(concat(["0x06", tx])), sphincsProxy: predict(pq),
  hybrid, hybridProxy: predict(hybrid), reversedHybridProxy: predict([...hybrid].reverse())
}, null, 2));
