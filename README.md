# ZKML three-party prototype

This is a small, working demo of a zero-knowledge machine learning setup
with three separate parties: a data holder, a model owner, and a querier
(verifier). It runs real `ezkl` proofs over a logistic regression trained
on the Titanic dataset, and it comes with a handful of attacker toggles so
you can actually try to cheat the system and watch whether the querier
catches it.

It was built to test a specific claim: that a verifier following a
particular checklist (fetch the registry entry straight from the log,
check inclusion and consistency proofs, verify the proof against a pinned
verifying key, and compare the proof's input commitment to what's
registered) can catch a model being swapped out, or input data being
swapped, replayed, or served out of an unlogged history. Rather than just
arguing this on paper, this prototype lets you flip the switch and watch
it happen.

## What's here

Three independent processes, each its own FastAPI server with a small web
page and a live log:

- **Data Holder** holds the Titanic records, signs a commitment for each
  one, and keeps the append-only registry log (a Merkle tree with signed
  tree heads, inclusion proofs, and consistency proofs).
- **Model Owner** holds the trained weights and the proving key. On
  request it fetches a passenger's features from the Data Holder, runs
  inference inside the circuit, and hands back a prediction plus a proof.
- **Querier** asks for a prediction and then runs the full verifier
  checklist on the response before accepting it.

Nobody but the Model Owner ever sees the raw features or the weights. The
Querier only ever sees a prediction, a proof, and a commitment.

## Setting it up

You'll need Python 3.11+ and these packages:

```
pip install fastapi uvicorn requests ezkl torch numpy pandas
```

The Titanic data (`data/titanic_raw.csv`, `data/passengers.json`) is
already checked in, so you don't need to regenerate it. What you do need
to generate locally is the proving keys, because they're too large to put
in git (about 1.4GB each, one for the real model and one for the "rogue"
model used in one of the attack toggles). Run this once:

```
python3 model/train_model.py
```

It trains the real model, builds a second model with different weights
for the rogue-model toggle, and runs `ezkl`'s full setup for both (this
part takes a few minutes, it's generating actual proving keys, not
pretending to). Once it's done you'll have everything in `artifacts/`.

If you ever want to regenerate the Titanic data from scratch instead of
using the checked-in copy, run `python3 data/prepare_titanic.py` first.

## How to use this

Everything is driven through `manage.py`:

```
python3 manage.py start      # starts Data Holder, Model Owner, Querier in order
python3 manage.py status     # confirms all three are healthy
python3 manage.py urls       # prints the three URLs
python3 manage.py stop       # shuts everything down cleanly
```

Once it's up, open these three pages in your browser:

- Data Holder: http://127.0.0.1:8101
- Model Owner: http://127.0.0.1:8102
- Querier: http://127.0.0.1:8103

Each page shows what that process is doing in plain language by default,
with a "Technical view" checkbox if you want the more precise, jargon-y
version of the same log instead.

![Data Holder landing page](screenshots/dh_overview.png)
![Model Owner landing page](screenshots/mo_overview.png)
![Querier landing page](screenshots/v_overview.png)

## The normal path

On the Querier's page, type a passenger id (1 through 891) into the box
and click "Run query." The Querier asks the Model Owner for a prediction,
gets back a proof, and then works through its checklist step by step:
proof verification, model identity, pulling the registry entry straight
from the log, checking the signed tree head and its consistency with
whatever this session saw last time, checking the entry's inclusion proof,
and finally comparing the proof's own commitment against what's actually
registered. If everything lines up, it accepts.

![A normal query, accepted](screenshots/v_normal_accept.png)

## Malicious toggles

Each of the first two parties has its own attack panel, with buttons to
arm and disarm each toggle. They're one-shot unless noted otherwise:
arming one affects only the very next request, then it turns itself back
off.

### Serve the wrong passenger's data (Data Holder, G5)

Arm this with a target id, then query a *different* passenger. The Data
Holder quietly serves the target's features and salt instead of the ones
actually requested. Nothing announces the swap. The Querier has no way of
knowing in advance, but it catches it anyway, because the commitment
baked into the proof (computed from whatever data the Model Owner actually
got) no longer matches the commitment registered for the id that was
asked for.

![Wrong-index toggle armed on the Data Holder](screenshots/dh_wrong_index_armed.png)
![The Querier rejects it](screenshots/v_attack_reject.png)

### Replay a stale version (Data Holder, A3 / freshness)

Arm this with a target id and the Data Holder immediately bumps that
passenger to a new, genuinely logged version, then serves the *old*
version on the next request for that same id. This is meant to simulate
an update happening, and someone trying to pass off outdated data as
current. The Querier's freshness check catches it the same way: it always
works out "current" for itself from the log it just fetched, never from
whatever the Data Holder claims.

### Use a different model entirely (Model Owner, G4)

Arm this and the next prediction is actually computed and proved using a
completely different model (different weights, its own independent
trusted setup), while still claiming to be the approved one. The proof
simply fails cryptographic verification against the pinned verifying key,
before the Querier even gets to checking anything else.

![Rogue-model toggle armed on the Model Owner](screenshots/mo_rogue_armed.png)
![The Querier's proof check fails immediately](screenshots/v_rogue_reject.png)

### Show two verifiers two different "truths" (Data Holder, A1 / equivocation)

This one isn't one-shot. Arming it forks the log into two branches that
diverge by one entry for a chosen passenger, both signed with the same
key. One named verifier keeps seeing the original branch, another named
verifier is shown the diverging one. Neither verifier can catch this on
its own, since each branch is internally consistent, the whole point is
that nothing *looks* wrong from inside either branch. The only way to
catch it is to compare two verifiers' views side by side, which is what
the Querier's "Compare two verifiers" box does.

To actually see this, you need a second, independent Querier process (not
just a second browser tab):

```
python3 manage.py launch-querier --port 8104
```

Open `http://127.0.0.1:8103` and `http://127.0.0.1:8104` side by side.
Each page shows its own verifier id. Arm the fork on the Data Holder with
those two ids, use each verifier's own "Audit log only" button (not "Run
query" on the diverging passenger, since a real prediction only matches
one branch's story and would just reject for an unrelated reason), then
use either Querier's "Compare two verifiers" box to see the split.

### What doesn't get a toggle

Two things in the registry design were deliberately not built as live
toggles, because there was nothing left to demonstrate:

- **A signed entry that's never added to the log.** There's no code path
  for this to reach the Querier at all. It only ever reads entries by
  pulling them straight from the log itself, never from anything handed to
  it directly, so an unlogged entry just has nowhere to go.
- **Registering the same data under two different ids.** Nothing in the
  design ties one id's registration to another's, so this isn't caught by
  anything here. It's an open limitation, not a closed gap: it rests on
  the Data Holder being honest about what it registers in the first place,
  the same assumption the rest of the design already depends on.

## A note on scope

The equivocation toggle demonstrates the gap itself, and the "Compare two
verifiers" action is a stand-in for what a real fix would check
automatically (verifiers cross-checking the log's history against
something neither party solely controls, like a public blockchain). That
fix itself isn't built here. The verifier id each Querier process uses to
key the fork and the comparison is also just a self-reported string for
this demo, not a cryptographic identity.
