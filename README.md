# CashFusion ZK proof of concept

Can a participant prove that **all 23 of their components were submitted and every required input was signed**, while keeping the mapping between their commitments and the public components private?

This Python experiment explores that question with three simulated players. It also tests whether a verifier can reject an unauthorized extra component as it arrives, without a server issuing blind signatures.

> **Research prototype.** The scripts use synthetic data and run in one process. They do not connect to Bitcoin Cash, handle funds, or provide network anonymity. The construction has no formal security proof or independent audit. Never enter real keys.

## Quick start

Use Python 3.10+ and a system installation of libsodium 1.0.18 or later. The scripts load libsodium through Python's standard-library `ctypes` module.

```bash
# Ubuntu / Debian
sudo apt install libsodium23

# Or on macOS
brew install libsodium
```

Start with [cashfusion_poc2.py](cashfusion_poc2.py). Run these commands from the repository root:

```bash
python3 cashfusion_poc2.py --slots 5     # Quick demo with smaller rings
python3 cashfusion_poc2.py               # Full 23-slot simulation
python3 cashfusion_poc2.py --omit-alice  # Withhold one component before signing
python3 cashfusion_poc2.py --test        # Run 14 unit tests
```

The `--slots` option accepts 4 through 23 and changes the number of components per player. There are always three players. [cashfusion_poc.py](cashfusion_poc.py) is the original five-test version. It starts with an assembled component set and skips individual admission checks.

## Reading the demo

In the default run, Alice, Bob and Charlie register 23 slots each. Inputs have positive amounts, outputs have negative amounts, and blanks contribute zero. Each player creates one output equal to the sum of their inputs. The example ignores fees.

| Event | Expected behavior |
| --- | --- |
| An extra component arrives before the legitimate submissions | Reject its proof and keep accepting submissions. |
| A valid packet arrives twice | Count the component once, even if the second proof is freshly generated. |
| All 69 components arrive | Verify each player's 23 claims and proceed to signing. |
| All six signatures verify | Report success. A real successful round would end here. |
| The demo removes one of Charlie's signatures | Exclude that input from the eligible set, leaving 68 components. Alice and Bob prove completeness. Charlie supplies no complete bundle. |
| Separate run with `--omit-alice` | Only 68 components arrive. Alice lacks a complete bundle, so the round stops before signing. |

The default run deliberately shows both signature outcomes using the same fixture. An **exclusion candidate** is a participant whose complete proof bundle was unavailable or invalid. That result alone cannot distinguish deliberate disruption from a delivery failure.

## Three uses of one proof

The key difference between admission and completeness is which side of the relationship is public.

| Phase | Public claim | Hidden choice |
| --- | --- | --- |
| Reverse membership at admission | This submitted component matches a registered slot. | Which slot |
| Forward membership after collection | This registered slot matches a received component. | Which component |
| Restricted forward membership after a signing failure | This slot still matches an eligible component. | Which eligible component |

At admission, a packet contains a component and a proof. The verifier checks it against the frozen registration list. It counts distinct components by their canonical digest, so retransmissions do not consume additional slots.

At the deadline, each participant supplies one forward proof per registered slot. The verifier checks the total count, per-player balances, distinct component keys and globally unique key images. A player can always stop sending messages. The protocol checks completeness before proceeding.

For signing blame, the verifier checks ordinary Ed25519 signatures over the mock session digest. It builds a new set containing signed inputs, outputs and blanks. Each participant proves completeness again against that smaller set. Signature verification happens outside the OR proof.

## What the proof checks

For each component, the player generates a fresh proof secret $x$ and public key $P=xG$. This key is independent of the mock input's signing key. Each registration slot contains two Pedersen commitments and a key image:

$$
C=mG+rH, \qquad A=vG+sH, \qquad I=xH_p(P).
$$

- $m$ is a scalar derived from the round ID and the encoded component, including its type, 80-digit identifier, signed amount, proof public key and any spending public key.
- $v$ is the signed amount. The random scalars $r$ and $s$ hide the two committed values.
- $G$ is the Ristretto255 base point. The code derives $H$ and $H_p(P)$ with separate hash domains.
- $I$ is deterministic for the component key. Verifiers reject repeated images across all registrations.

Each OR branch pairs one registration slot with one component. The prover must know $r,s,x$ satisfying all four relationships **for the same pair**:

$$
C-mG=rH, \quad A-vG=sH, \quad P=xG, \quad I=xH_p(P).
$$

The prover simulates the other branches and uses the real witness to finish the remaining branch. The verifier checks that the branch challenges sum to the Fiat–Shamir challenge modulo the group order. Separate contexts bind proofs to admission, validation or blame.

For accounting, each participant discloses the sum of their amount blinding factors. The verifier checks that the sum of their amount commitments equals that scalar times $H$, as expected for a zero net contribution.

### Code map

| Function or class | Responsibility |
| --- | --- |
| `Secret.register`, `check_regs` | Create slots and check registration counts, balances and key images. |
| `prove_or`, `verify_or`, `reconstruct` | Shared proof arithmetic in both directions. |
| `Admission.submit`, `Admission.receive` | Produce anonymous-format packets, verify them and discard duplicates. |
| `Ring`, `completeness` | Check each player's registered slots against a common component set. |
| `acceptable`, `demo` | Verify signatures, form the restricted set and simulate failure. |

## Tests and performance

The 14 tests cover quotas, missing and extra components, duplicate packets, fresh proofs for repeated components, altered amounts, incorrect witnesses, cross-round replay, truncated proofs, balance checks and signing failures. Tests use smaller fixtures for speed.

One Python 3.13 run of the full demo took **14.275 seconds** on a single machine. This includes sequential proof generation and verification for the simulated group, plus the signing failure scenario. It does not measure network latency or per-wallet runtime.

With $M$ total slots, a full phase uses $M$ proofs with $M$ branches each. Each branch has four scalars. At 32 bytes per scalar, a 69-slot phase would require about 595 KiB for the proof scalars alone. The code uses Python objects and has no wire format.

## What remains open

- **Privacy.** Proving membership without publishing a slot index does not establish end-to-end anonymity. Public amounts, the one-output fixture, missing inputs and changes across retries can reveal groupings.
- **Proof security.** The combined proof, key-image unlinkability and repeated proofs over related sets need independent analysis. The demo returns an empty bundle when the prover lacks an eligible component. Passing tests do not establish soundness against arbitrary provers.
- **Coordination.** Every simulated player sees the same authenticated registrations and received messages. Real clients would need anonymous transport, agreement on deadlines and transcripts, and a policy for conflicting views.
- **Availability.** Verifying unsolicited proofs costs resources. This demo does not prevent flooding, credential sharing, Sybil participation or repeated aborts.
- **BCH integration.** The prototype uses Ristretto255 and Ed25519. It does not validate UTXOs, implement BCH scripts, calculate transaction fees or broadcast transactions.

## Background

- [CashFusion protocol specification](https://github.com/cashshuffle/spec/blob/master/CASHFUSION.md) — original blind-signature admission and blame phases.
- [Cramer, Damgård and Schoenmakers, 1994](https://ir.cwi.nl/pub/5182/05182D.pdf) — proofs of partial knowledge and OR composition.
- [Liu, Wei and Wong, 2004](https://eprint.iacr.org/2004/027) — linkable ring signatures.
- [libsodium Ristretto255 documentation](https://doc.libsodium.org/advanced/point-arithmetic/ristretto) — group operations used by both scripts.
