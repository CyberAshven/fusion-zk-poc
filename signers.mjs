// Three owners sign one BCH transaction, and Carol says something false about her coin.
// Compares SIGHASH_ALL (0x41) with SIGHASH_UTXOS (0x61). Made up coins, no network.
//
//   npm install --ignore-scripts @bitauth/libauth@3.1.0-next.8
//   node signers.mjs
const lib = await import(process.env.LIBAUTH_ENTRY ?? '@bitauth/libauth');
const vm = lib.createVirtualMachineBch2026(false);        // the consensus rules of 2026
const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'));
const join = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));

const names = ['Alice', 'Bob', 'Carol'];
const keys = ['11', '22', '33'].map((k) => bytes(k.repeat(32)));
const pubs = keys.map((k) => lib.secp256k1.derivePublicKeyCompressed(k));
const locks = pubs.map((p) => lib.encodeLockingBytecodeP2pkh(lib.hash160(p)));
const chain = [100000n, 70000n, 50000n].map((valueSatoshis, i) => ({ valueSatoshis, lockingBytecode: locks[i] }));
const token = { category: bytes('07'.repeat(32)), amount: 250n };
const carol = (coins, change) => coins.map((c, i) => (i === 2 ? { ...c, ...change } : c));
const tx = {
  version: 2, locktime: 0,
  inputs: ['aa', 'bb', 'cc'].map((id) => ({
    outpointTransactionHash: bytes(id.repeat(32)), outpointIndex: 0, sequenceNumber: 0xffffffff, unlockingBytecode: new Uint8Array(),
  })),
  outputs: [{ valueSatoshis: 218000n, lockingBytecode: locks[0] }],
};

const digest = (mode, coins, i) => lib.hash256(lib.encodeSigningSerializationBch({
  ...lib.generateSigningSerializationComponentsBch({ transaction: tx, sourceOutputs: coins, inputIndex: i }),
  coveredBytecode: locks[i], signingSerializationType: Uint8Array.of(mode),
}));

// said: what Carol tells the others. own: what she uses for her own signature. real: what the chain has.
const cases = [
  ['Nobody lies', { said: chain, own: chain, real: chain }],
  ['Carol says 1000 satoshis too much, and signs that',
    { said: carol(chain, { valueSatoshis: 51000n }), own: carol(chain, { valueSatoshis: 51000n }), real: chain }],
  ['Carol says 1000 satoshis too much, but signs the true amount',
    { said: carol(chain, { valueSatoshis: 51000n }), own: chain, real: chain }],
  ['Carol does not mention the token on her coin, and signs without it',
    { said: chain, own: chain, real: carol(chain, { token }) }],
];
for (const [title, { said, own, real }] of cases) {
  console.log(`\n${title}`);
  for (const mode of [0x41, 0x61]) {
    const sigs = keys.map((k, i) => lib.secp256k1.signMessageHashSchnorr(k, digest(mode, i === 2 ? own : said, i)));
    const wrong = (coins) => names.filter((_, i) => !lib.secp256k1.verifySignatureSchnorr(sigs[i], pubs[i], digest(mode, coins, i))).join(', ') || 'none';
    const signed = { ...tx, inputs: tx.inputs.map((input, i) => ({
      ...input, unlockingBytecode: join(lib.encodeDataPush(join(sigs[i], [mode])), lib.encodeDataPush(pubs[i])),
    })) };
    const accepted = vm.verify({ transaction: signed, sourceOutputs: real }) === true;
    console.log(`  0x${mode.toString(16)}  wrong signatures, going by what was said: ${wrong(said).padEnd(6)} by the chain: ${wrong(real).padEnd(18)} transaction ${accepted ? 'valid' : 'not valid'}`);
  }
}
