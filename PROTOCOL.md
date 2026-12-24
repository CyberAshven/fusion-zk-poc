# Fusion Board v1

Experimental single-process protocol for synthetic inputs. The reference implementation is
`poc4.py`. It uses the component, registration and proof routines in
`cashfusion_poc2.py` and the immutable transaction and signature checks in `poc3.py`.
It cannot spend funds. MUST and SHOULD below describe this simulation profile.

## Run

```sh
python3 -B poc4.py
python3 -B poc4.py --slots 23 --scenario missing
python3 -B poc4.py --scenario omitted
python3 -B poc4.py --jsonl
python3 -B poc4.py --scenario dropout
python3 -B poc4.py --test
```

Python 3.10+ and libsodium 1.0.18+ are required. Default rounds use four slots
per participant for speed. With 23 slots each, the same six inputs and three
outputs are padded with 60 blanks. Default diagnostics reveal which simulated UTXOs belong to each alias.
Keep those logs private. JSONL prints the complete public stream,
one message per line, without diagnostic text.

## Interfaces and trust

The harness calls `fetch_participants()` once per round. The default local source
returns Alice, Bob and Charlie. Pass `roster_source` to `run()` to supply a
different zero-argument lookup function. Empty rosters, blank aliases and
duplicate aliases are rejected before registration.

The harness supplies a fresh 32-byte round ID, an ordered roster of unique
aliases, a common slot count S, an empty board and a common synthetic UTXO
directory. N is S times the roster size. All clients MUST use the same parameters.
The harness controls phase boundaries and simulates deadlines by closing batches.
It has access to all wallets and is trusted for scheduling and isolation.

| Boundary | Method | Contract |
|---|---|---|
| Transport | `post(message: str)` | Append one complete serialized envelope |
| Transport | `read() -> tuple[str, ...]` | Return an immutable ordered snapshot of all messages for this round |
| Wallet | `get_utxos() -> tuple[UTXO, ...]` | Return selected synthetic coins with reference, amount and public key |
| Wallet | `get_fresh_address() -> str` | Reserve a new synthetic receiving reference |
| Wallet | `sign_input(tx, position) -> bytes` | Check the coin and wallet payout, then return a detached signature |

A transport adapter MUST provide the same closed history to everyone before
advancing a phase. Named posts require authenticated aliases. Anonymous batches
require sender-unlinkable delivery for privacy. PublicBoard only stores strings.
It does not authenticate, hide timing, enforce deadlines, prevent late posts,
or detect split views. The harness supplies sender labels and shuffles batches.
The board does not need wallet access. Wallet adapters never publish keys or
proof witnesses. Participant holds the local commitment secrets.

## Wire format

Each envelope MUST contain exactly these fields. This example shows a freeze
acknowledgment with placeholder bytes and whitespace for readability.

```json
{
  "version": 1,
  "round_id": "0000000000000000000000000000000000000000000000000000000000000000",
  "type": "freeze",
  "sender": "Alice",
  "body": {
    "freeze_revision": 0,
    "root": "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
  }
}
```

Wire text uses Python json.dumps with sorted keys, compact separators, ASCII
escaping and no NaN. Hex strings are lowercase. H32 and H64 denote 32 and 64
bytes respectively, encoded as twice that many characters. Round IDs are H32.
A scalar is a canonical unsigned decimal string below lab.Q. Amounts are
canonical signed decimal strings. JSON serialization is separate from the
binary transcript encoding inherited from the two earlier programs.

| Type | Sender | Body fields | Expected count |
|---|---|---|---|
| register | alias | rows array of S Row, blind_sum scalar | One per alias |
| freeze | alias | root H64, freeze_revision integer | One per active alias per revision |
| admit | null | component Component, proof Proof | N distinct accepted components |
| validate | alias | tx H64, proofs array of S Proof | One per alias |
| sign | null | tx H64, input_id H64, signature H64 | One per input |
| final | null | tx H64, inputs array of SignedReference | One for a successful round |
| blame | alias | tx H64, eligible array of H64, proofs array of Proof | One response expected per alias |

- Row has exactly `C`, `A`, `image`, each H32. Row order is fixed at registration.
- Component has `kind`, `reference`, `value`, `component_key`, `spend_key`.
  Reference is an 80-digit ASCII string representing a coin, receiving address
  or blank ID. Component key is H32. An input has positive value and H32 spend
  key. An output has negative value and empty spend key. A blank has zero value
  and empty spend key. Absolute values must be below 2^60.
- Proof is an ordered array of branches, each an array of four scalar strings
  in the order used by lab.verify_or. Admission uses N branches in sorted alias
  order then row order. Validation and blame use one branch per candidate in
  snapshot order. Bundle proofs follow the participant's original row order.
- SignedReference has `input_id` and `signature`, both H64. Final entries
  follow input order in the frozen snapshot.

## State transitions

1. **Register.** Each participant selects 1 through S−1 coins, reserves one
   output for their sum and pads to S slots with blanks. Fees are zero.
   Shuffle privately. Publish only the registration rows and aggregate blind.
   Require the full roster and lab.check_regs.
2. **Freeze.** Each participant compares its own registration and publishes
   lab.session(round_id, empty_items, registrations). Start at freeze_revision 0.
   Require at least two participants. A conflicting root or duplicate reply aborts.
   At each simulated batch deadline, remove missing responders. Abort below two.
   Otherwise, if anyone was removed, increment freeze_revision and repeat steps
   2.6–2.8 with the same round ID and unchanged registrations of the survivors.
   Compute the root over active aliases only. Earlier acknowledgments remain on
   the board but never count toward a later revision. Require unanimous agreement
   before admission. Only the final roster participates in subsequent phases.
   This retry is allowed only before disclosure. The dropout scenario skips the
   last participant's first acknowledgment.
3. **Admit.** Publish one anonymous component and proof per slot. Rebuild
   lab.Admission from the frozen registrations. Ignore repeats of an accepted
   component. Sort accepted items by Component.encode(). At batch close,
   fewer than N distinct items leads directly to admission blame.
4. **Validate.** Each client independently reconstructs the snapshot, checks
   public constraints, total balance, input references, amounts and public keys
   against the directory, and all its own components. The transaction ID tx is
   lab.session(round_id, items, registrations). Each alias publishes a fresh
   validation bundle. Signing requires every registered alias to pass for that tx.
5. **Sign.** Input ID is Component.encode() of the original component.
   Position is the zero-based index in the complete sorted list including blanks.
   Wallets sign UnsignedRound.signing_message(position). Each verifier rebuilds
   this message from tx, position and input ID and verifies with the admitted
   spend key. A signature never changes the component ID. At batch close,
   missing or invalid signatures trigger signing blame.
6. **Finalize.** Require every input verified. Publish a final record referencing
   the original transaction and ordered signatures. The public stream supplies
   the components. A reader MUST reconstruct and verify them before trusting
   this record. The simulator checks the posted record against the assembled
   result and stops without a blockchain broadcast.
7. **Blame.** Each client derives the candidate list from the closed board.
   Admission failure uses all accepted items and their partial transcript.
   Signing failure retains the frozen tx and filters out only inputs lacking a
   valid signature. Preserve order. Publish the candidate IDs and fresh blame
   bundle, or an empty bundle if unable to cover every row. Check every alias
   against the same candidate list. Missing or failed bundles are exclusion
   candidates. Stop the round. Any retry requires a fresh round and new secrets.

Malformed messages, wrong rounds, inconsistent roots, conflicting named posts,
invalid admission proofs, failed validation, unknown input IDs and duplicate
signatures abort processing. The reference driver raises exceptions for these
errors. It assumes a cooperative scheduler and does not implement recovery,
spam control or an adversarial network parser.

## Phase guide

All seven phases match the numbered console trace. Phase 5 private diagnostics
link aliases to input IDs and signing positions. Keep this trace private and
use `--jsonl` to inspect only public messages. In the examples Alice,
Bob and Charlie have 23 slots each and select two, one and three inputs.

| Phase | New public messages in the successful example | Running total |
|---|---:|---:|
| 1 Registration | 3 named registrations | 3 |
| 2 Freeze | 3 named acknowledgments | 6 |
| 3 Admission | 69 unlabelled components with proofs | 75 |
| 4 Validation | 3 named bundles | 78 |
| 5 Signing | 6 unlabelled signatures | 84 |
| 6 Finalization | 1 assembled record | 85 |

Phase 7 runs only on the specified failure paths. It replaces finalization.
An admission shortage also skips phases 4 and 5.

### Phase 1 — Register commitments

Alice chooses what she wants to contribute. She publishes one group of
commitments under her alias. The wallet and component secrets stay local.

| Step | Operation and observable result |
|---|---|
| 1.1 | Fetch the roster once. Require at least two distinct nonblank aliases. |
| 1.2 | Read selected UTXOs from each wallet. The private trace shows each reference, amount and public spending key. |
| 1.3 | Add the selected amounts. For example, 30,000 + 20,000 = 50,000 sats. |
| 1.4 | Reserve one fresh receiving address in this wallet. |
| 1.5 | Create a single output. Alice receives 50,000 sats, represented as −50,000 in the balance calculation. |
| 1.6 | Pad with zero-value blanks. Alice needs 23 − 2 − 1 = 20 blanks. |
| 1.7 | Shuffle the 23 entries privately. Keep this order for registration and later proof bundles. |
| 1.8 | Generate a fresh component key and independent identity and amount blinding factors per slot. Keep these through any blame phase. |
| 1.9 | Build each row. C commits to a round-specific digest of the whole component, A commits to its signed amount, and image is derived from the ephemeral key. |
| 1.10 | Sum only the amount blinding factors modulo lab.Q. Publish the aggregate blind_sum. |
| 1.11 | Post one register message containing the ordered rows and blind_sum. Repeat 1.2–1.11 for the next wallet. |

The public sees which alias submitted each group. The input count, references,
amounts and receiving address appear in private diagnostics. Never share that
trace as an anonymous board export. Use `--jsonl` for board messages.

### Phase 2 — Freeze the registration set

Each participant runs 2.1–2.7 independently. Step 2.8 closes the attempt.

| Step | Operation and observable result |
|---|---|
| 2.1 | Read exactly one registration for each expected alias. Reject missing or duplicate registrations. |
| 2.2 | Rebuild the local registration from saved secrets. Compare all ordered rows and blind_sum with the posted copy. |
| 2.3 | Check each group has S rows and its aggregate scalar is in range. |
| 2.4 | Check every C, A and image is a valid nonidentity group point. Images must be unique across all groups. |
| 2.5 | For each alias compare the sum of its A points with its blind_sum times H. This checks committed balance. Correspondence with disclosed items is checked later. |
| 2.6 | Compute a single root over the entire active registration set using the order below. |
| 2.7 | Post a named freeze acknowledgment containing that root and the current freeze_revision. |
| 2.8 | At batch close compare all replies with the expected root. A conflicting root aborts. Only missing acknowledgments trigger roster reduction. |

**Reproducing the root.** Sort aliases by Python string order. Preserve row
order within each alias. The binary hash input is independent of arrival order.
The following pseudocode uses the original lab.digest and lab.enc routines.

```python
groups = []
for name in sorted(registrations):
    rows, blind_sum = registrations[name]
    records = [row.C + row.A + row.image for row in rows]
    groups.append(digest(b"group", name.encode("utf-8"), enc(blind_sum), *records))
root = digest(b"round", round_id, *groups)
```

Here enc uses 32 little-endian bytes. digest initializes SHA-512 with
`FusionLab-v1`, then prefixes each argument including the tag with its byte
length as an eight-byte big-endian integer. The revision is carried in the
acknowledgment. The changed roster changes the root.

**Retry example.** With `--scenario dropout`, Charlie misses revision 0.
Alice and Bob keep their original rows and round ID. They repeat 2.6–2.8
at revision 1 over 46 rows. The two previous acknowledgments remain visible
but cannot satisfy this revision. If only one participant remains, stop before
admission. The simulator closes a batch without waiting for a wall-clock timer.

### Phase 3 — Admit anonymous components

Steps 3.1–3.3 run locally for each remaining participant. Steps 3.4–3.9
describe the shared batch. The simulator prints these diagnostics once even
though participants later reconstruct the accepted set from the board.

| Step | What to check |
|---|---|
| 3.1 | Each participant confirms the same freeze revision and root as Phase 2. |
| 3.2 | Each proof covers all active rows. With 3 × 23 slots, each of 69 proofs has 69 branches. |
| 3.3 | Each JSON envelope carries one component and proof. Sender is null. The chosen row index stays local. |
| 3.4 | The simulator shuffles the batch and posts separate messages. The omitted scenario withholds one. |
| 3.5 | Read packets in arrival order. Check component shape and verify each new ID against the frozen rows. A duplicate is skipped without rechecking its proof. An invalid new proof stops the round. |
| 3.6 | Count distinct accepted IDs against the active slot count. |
| 3.7 | Sort by full binary component ID. The displayed counts and signed totals are diagnostic. |
| 3.8 | Compute the transcript over the round ID, active registrations and sorted components. A partial set also has a transcript for blame. |
| 3.9 | Full count proceeds to validation. A short batch goes to blame without signing. |

Packet numbers are arrival positions, not transaction positions. IDs in the
trace are abbreviated. The board exposes component references and amounts.
Phase 1 private logs can link them to owners, so keep the combined trace private.
Admission checks a component against a hidden registration row. Phase 4 still
checks the synthetic UTXO directory and every participant's complete bundle.

### Phase 4 — Validate the unsigned transaction

Phase 3 asks whether each disclosed component fits a registered row. Phase 4
also checks coverage in the other direction. Each participant must account for
every one of their registered rows using the common component set.

| Step | Operation and observable result |
|---|---|
| 4.1 | Rebuild admission from the public board and compare the registration root with the locally frozen root. |
| 4.2 | Require N well-formed components, unique references and component keys, valid registrations, at least one input and a zero net sum. |
| 4.3 | For every input, look up its reference in the synthetic directory. Require the exact amount and public spending key. |
| 4.4 | Confirm every component prepared by the local wallet appears unchanged, including its receiving output and blanks. |
| 4.5 | Compute tx by extending the round digest arguments after the group hashes with the sorted component IDs. The result must match the Phase 3 transcript. |
| 4.6 | Save the approved unsigned round. Post a named validate message with tx and one fresh proof per original row in row order. |
| 4.7 | Verify all active aliases against the full candidate list. A missing bundle, wrong transcript or failed proof stops signing. |

For the example, each of three validate messages contains 23 proofs. The
public can see the alias and verification outcome. The message does not list
which of the 69 components correspond to that alias.

### Phase 5 — Collect detached signatures

A component keeps its original ID throughout the round. The signature is
attached separately. Alice's two inputs require two sign messages.

| Step | Operation and observable result |
|---|---|
| 5.1 | Each participant checks local approval and every Phase 4 bundle before requesting a signature. |
| 5.2 | Find locally owned inputs in the frozen list. Positions are zero-based and include outputs and blanks. |
| 5.3 | The demo wallet checks that it holds the exact coin and that the total payout to its reserved addresses equals its selected input total. |
| 5.4 | Sign the message below with the matching synthetic Ed25519 spending key. Keep the key local. |
| 5.5 | Shuffle and post one sign envelope per input with null sender, tx, input_id and signature. |
| 5.6 | Reject unknown IDs, duplicate signatures or a different tx. Verify each well-formed signature against the admitted public key and locally reconstructed message. |
| 5.7 | At batch close, all six valid signatures lead to Phase 6. Missing or cryptographically invalid signatures lead to Phase 7. |

```python
input_id = item.encode()
message = digest(b"poc3/input", tx, enc(position), input_id)
```

The tag is inherited from poc3.py. The signing trace abbreviates the ID and
message for display. The verifier uses the full bytes. The original unsigned
component is still the object used for any later proof.

### Phase 6 — Finalize the successful round

| Step | Operation and observable result |
|---|---|
| 6.1 | Check that filtering for valid signatures leaves the full original list unchanged. |
| 6.2 | Collect verified input IDs and detached signatures in frozen input order, independent of signature arrival order. |
| 6.3 | The harness posts one final message with null sender, the approved tx and the ordered inputs array. |
| 6.4 | Read the board back and require exactly one final record equal to the locally assembled result. |

A successful example ends with six verified signatures. The final message
refers back to earlier components. It is a simulation record with no network
broadcast or confirmation of payment.

### Phase 7 — Check accountability after an incomplete batch

| Step | Operation and observable result |
|---|---|
| 7.1 | Identify whether admission or signing was incomplete. Never post a final message on these paths. |
| 7.2 | Each participant reconstructs candidates independently from the common board. Preserve the Phase 3 sort order. |
| 7.3 | For admission failure use the partial snapshot transcript. For signing failure retain the original approved tx and leave all surviving component IDs unchanged. |
| 7.4 | Generate fresh proofs for all original rows against the eligible list using the blame context. The demo returns an empty bundle if any local component is absent. |
| 7.5 | Post one named blame message containing tx, the ordered eligible IDs and the bundle. |
| 7.6 | Check every active alias against the same transcript and candidate IDs. Verify full bundles. Report each result and stop. |

| Example at 23 slots | Eligible components | Transcript | Outcome |
|---|---:|---|---|
| `--scenario omitted` | 68 accepted components | Partial, 68 items | No signing |
| `--scenario missing` | 68, including all outputs and blanks | Original, 69 items | Five of six signatures verified |

The driver withholds Charlie's last packet before shuffling in these examples.
Alice and Bob can each account for 23 rows. Charlie has only 22 eligible items
and returns an empty bundle. A failed bundle flags incomplete participation.
It does not distinguish a lost message from a deliberate omission. A new
attempt after disclosure starts with fresh secrets and a new round ID.

## Privacy and scope

A failed bundle alone cannot establish deliberate misconduct. In the single
missing-input example the public failure may link that input to the failing
alias. Public amounts can also reveal ownership. No claim of network anonymity
or audited proof security is made. The synthetic directory is provisioned from
the demo wallets. Real chain lookup, transaction serialization, fee policy,
script validation, wallet authorization, BCH signing and broadcast are outside
this profile. Replacing the transport alone does not provide those functions.

## Running separate processes with poc5.py

```sh
python3 poc5.py --scenario simpsons
python3 poc5.py --slots 23 --color
python3 poc5.py --scenario missing
python3 poc5.py --scenario omitted
python3 poc5.py --scenario dropout
python3 poc5.py --jsonl
python3 poc5.py --test
```

The parent relays closed batches. Each alias runs in a fresh Python interpreter
and creates its own wallet after startup. No wallet object or proof witness is
passed to another process. Each worker maintains a local copy of the board and
receives the same JSON messages. Workers independently verify bundles, signatures
and the final record or blame outcome. The relay compares their reports. The
first active alias posts the final record. Only the simulator prints process IDs
and reports. The verbose local diagnostics of earlier programs stay suppressed.

The synthetic coin directory is a separate, shuffled bootstrap batch containing
public references, amounts and public keys. It is excluded from the JSONL board
export. The directory is self-reported and cannot establish real coin ownership.
The relay sees which pipe submitted each packet before shuffling. Separate memory
spaces do not provide anonymity against the relay or the host operating system.
A batch closes when every live worker responds. Dropout simulates a missing
acknowledgment. A stuck worker triggers a 300-second watchdog and aborts the run.

### Bart and Lisa single-row demonstration

Use `--scenario simpsons` for both tests with the same fresh commitment and
transcript. Running `bart` and `lisa` separately creates independent fixtures.
These fixtures have their own JSON format and do not run a complete transaction.
Alice registers one blank and publishes three example components. The fixture
labels deliberately reveal which candidate is the example match for teaching.

* Bart offers only foo and bar. Alice cannot supply a complete bundle. Bob and
  Charlie reject the empty bundle. This expected failure is a successful test.
* Lisa also includes the original blank. Alice generates one fresh three-branch
  proof. Bob and Charlie each verify it using the same public registration row.

The candidate set varies while the registered row stays fixed. A changed set
requires a new proof. The demonstration checks behavior for these two examples
and does not establish security against adversarial participants.
