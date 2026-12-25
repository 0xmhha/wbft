# Explicit recent participation in a node

`node.Config.Observation` is absent by default. An explicit configuration
selects the activation boundary, positive recent-retention H, proof window k,
all consensus observation limits and local recovery/witness budgets. It changes
no candidate diligence, qualification, validator selection or fee calculation.
These parameters require agreement among operators before network activation;
no production values are supplied by the library.

The observation policy is persisted separately and checked on every normal
restart. Removing the option or changing the policy digest refuses to start a
home with persisted observation data. The functional journal supports an explicit
recent-observation profile; it records the exact policy, local replay bounds and
a writer-start checkpoint bound to the actual application head. The separate
completed-write/accepted-input cache policy still requires its journal to be
disabled until its own replay profile is implemented. Hardware power-loss
durability is not established by normal shutdown/restart tests.

## Candidate and admission paths

The builder computes the existing consensus and epoch fields first, then calls
`app.PrepareObservation`. The SDK calls this extension after execution
finalizers and before constructing the block, receipts or any hash-keyed cache.
The returned carrier is frozen before its own signatures. Commit callbacks
replace only the nested current round/certificates. Proof and observation bytes
remain unchanged, so the block identity is stable throughout sealing.

`codec.DecodeExtra` remains the strict legacy decoder. Explicit consensus
primitives use `DecodeConsensusExtra` only as a nested format view; that view
supplies no admission authority. A full header environment requires its
configured `ObservationVerifier`. It selects activation from the actual
parent's next height, checks the exact policy/version and runs the observation
transition after all existing ordered header/execution checks. A disabled full
verifier keeps legacy admission. A light verifier has no automatic V2 mode.

An application's independent full header verifier must obtain
`Node.ObservationVerifier()` and set `header.Env.Observation` when its
observation option is configured. It must refuse verification until that gate
is available. This does not replace its other header, execution or epoch rules.

## Witness intake and proof selection

The functional witness sink receives copied extra-seal entries retained by
ordinary consensus processing. It does not consume diagnostic records, create
new network messages or infer timing from signatures. Intake independently
checks historical signer membership and BLS against stored hash-bound targets.
Intake retains the verified message's existing uint32 BLS signing domain,
including the established full-view round projection. A stored local certificate
does not choose the later successor-bound final round used for proof selection.

`witnessItems`, `witnessBytes` and `witnessChecksPerStep` explicitly bound the
local durable spool and per-step verification. Source scanning rotates through
available entries. Duplicate verified entries require no new verification.
Expired records are removed from the spool. A dropped or unavailable local
witness is an intake limitation, never proof of intentional nonparticipation.

Selection considers permitted older targets before newer ones. For each target
and phase it starts with an intact parent certificate when available, then adds
only verified individual signatures at indices absent from that certificate.
Each signer contributes once. Overlapping aggregates are never added. Proofs
are ordered by full target height and phase and bound by the policy's proof
limit. The engine verifies their canonical encoding, historical authority and
BLS before a candidate can be submitted.

## State, recovery and status

Canonical adoption recomputes the observation state and persists a bounded
checkpoint. Restart anchors that checkpoint in the application's actual head
ancestry. Checkpoint metadata supplies only a lookup hint. A trusted suffix is
replayed with full historical finality and observation checks; an ahead,
unrelated or out-of-budget checkpoint refuses observation recovery. Hash-only
ancestry is bounded by `historyWalk` and `replayHeaders`; a nearer independently
trusted checkpoint is needed when those bounds are insufficient. The error of
the refused start names the blocks and says how to start.

A state/checkpoint failure makes observation verification/building unavailable
until the node starts again, for example when the disk is full while the node
writes `state.rlp`. The node logs an error that names the block and the cause,
and emits a `HEALTH` event with `what` = `observation_unavailable`. It then
refuses headers and proposals with `app.ErrTemporary`: the failure says nothing
about the header (see "Temporary refusals"). Fix the cause and start the node
again; nothing else ends this state.

Until then the node stores no later block, and the consensus core is not told
of the block whose state could not be written. A validator votes for no later
block, with every setting of the core. It keeps its peers, so only the error,
the `HEALTH` event, the status `UNAVAILABLE` in `wbft_nodeInfo.observation` and
a head that stands still show it. The others see an offline validator. When more
than F validators are in this state at once, for example because their disks fill
up at the same time, the network decides no block until enough of them were
started again. Measured with four validators: with one of them in this state
the other three went on, with two the chain stood still, and it went on after
the two were started again.
Witness spool errors are exposed separately. `wbft_nodeInfo.observation`
reports the policy digest, H, activation, k, latest matured and last settled
intervals, local witness count/drops/errors and availability. These counters
are observation metadata, not economic weights or a missing-signature score.

## What replayHeaders bounds

To derive the state of a block, a node replays the headers after the last head
the application reported, or from the activation on when there is no state yet.
`replayHeaders` is the largest number of headers of one such replay. It is a
local bound: it is not part of the policy digest, and nodes of one network can
use different values.

**Smallest value.** The configuration accepts 1, but use at least 2. An
application stores block N before it reports N as the head, and a block N+1 that
a peer sends can be checked in between. Its check then replays block N, and with
the value 1 the node refuses N+1. An application that stores several blocks
before it reports a head needs one more than that number. The blocks of all
paths count together, for example those of a synchronisation and those that
peers send meanwhile.

**Batches.** An application that checks many headers before it reports a head
makes the replay longer with every header. The node accepts only the first
`replayHeaders` headers after the last reported head and refuses the next one
with `app.ErrTemporary`, because the state of a block beyond the bound could
not be derived after the block was stored. It goes on when the application has
stored the accepted blocks and reported the last one. An application should
therefore store blocks in small parts and report a head after each part.

**Stored blocks.** The state of a block below the last reported head is derived
from the activation on. The node therefore refuses to check the header of a
stored block again, also with `app.ErrTemporary`, when the block is above the
`replayHeaders`-th block from the activation on. An application should skip the
blocks that it has stored when a synchronisation delivers them again. A block
can also be stored and reported on one path between the moment another path
looked for it and the moment that path checks its header.

**No value prevents every refusal.** A larger value makes the refusals above
rarer at most: the chain grows beyond every value, and a failed write of
`state.rlp` does not depend on it.

**A larger value is no remedy for large batches.** The check of every header in
a batch replays all headers before it, so the cost grows at least with the
square of the batch. Checking one batch of headers of a chain with one
validator took (Apple M2 Max, load average 10 to 20):

| Headers in the batch | Time |
|---|---|
| 8 | 0.16 s |
| 16 | 1.1 s |
| 32 | 5.9 s |
| 64 | 51 s |

**New nodes.** Use a full synchronisation, or copy the data of the application
together with `observation/state.rlp` from a stopped node with the same policy.
A snap synchronisation stores the headers of the whole chain before it reports
a head. It works only for a chain with at most `replayHeaders` blocks from the
activation on.

**Starts.** A start replays from `observation/state.rlp` to the head once, so its
cost grows only with the number of headers. When they are more than
`replayHeaders`, the start is refused and the error names the value that is
enough. This happens to a node of an earlier version that stored one block more
than it could replay. Start with that value, and go back to the usual one after
the node stored a new block, which writes `state.rlp` again. The same applies
to a node without `state.rlp` whose head is far above the activation.

## Temporary refusals

A header check that ends with `app.ErrTemporary` says something about this node
and nothing about the header. For such a block an application should

- keep the peer that sent it, and not record the block as bad;
- get the block again later, unless it is stored by then;
- wait before it tries again. After a failed write of `state.rlp` every check
  fails until the node starts again, so retries without a pause never end.

A validator with `commit_watchdog` should also have `ignore_local_bad_blocks`.
When the import of a decided block fails and the application does not record
the block as bad, `commit_watchdog` alone keeps the node in the decided view
until the block arrives on another path or F+1 other validators change the
round. With both settings, the next round timeout starts the next round. Select
both on every validator: the round changes of F validators or fewer do not move
those that have `commit_watchdog` alone.

The next round does not make the block checkable. A node that still cannot check
it refuses it there as well, and with more than F such validators no round
decides it until they can. The settings do not help after a failed write of
`state.rlp` either: the block was stored then, and only a new start lets the
node go on. A node without a validator key runs no consensus core, so the two
settings have no effect there.

## JSON configuration

`ObservationConfig` uses canonical decimal strings for `chainId`, `activation`
and `retention`, preserving values wider than 64 bits. Every field is required
and unknown fields are refused. Its fields are:

- `chainId`, `genesisHash`, `activation`, `retention`, `window`;
- `codec`: `extraBytes`, `proofs`, `settlementRows`, `validators`;
- `stateBytes`, `checkpointBytes`, `addressRows`;
- `historyWalk`, `replayHeaders`;
- `witnessItems`, `witnessBytes`, `witnessChecksPerStep`.

The SDK home accepts this object under `observation`. The compatibility node
accepts a file through `--wbft.observation`. The existing journal option can
explicitly disable recording; observation does not require that opt-out.
No configuration example enables a production network implicitly.

## Functional journal replay

An absent observation option preserves the legacy segment bytes and replay
behavior. The new optional segment field has an explicit profile and preserves
full-width chain ID, activation and H as canonical decimal strings. Policy
limits and digest are verified before reconstructing the recorded core. An
unknown profile remains readable for diagnosis but cannot enable replay.

`wbft-replay` and `stepdriver.RunTrace` require an independently supplied
canonical chain. Checkpoint metadata only locates its matching header; the
engine checks its policy, lineage and state root against that header. This
permits a new writer after a long activated chain without walking back to
activation. Subsequent head transitions verify hash-bound historical authority,
BLS finality and observation state within the explicit replay/history limits.
An ahead, missing, unrelated or changed checkpoint does not become a trusted
anchor. A missing observation profile cannot silently replay a V2 head.

The original core output and validator-set digests are still compared for every
recorded step. Application proposal answers remain recorded answers; this is
not an independent re-execution of transactions or a reconstruction of all
physical runtime queues. The canonical observation state and durable local
witness spool are recovered separately by the node before its core starts.
