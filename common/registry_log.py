"""Data Holder's append-only registry log: Merkle tree of signed per-record
commitment entries, giving Signed Tree Heads (STH), inclusion proofs, and
consistency proofs -- the mechanism `SYSTEM-DESIGN.md` §4.1 adopted to close
the shadow-entry (A2), freshness-circularity (A3), and equivocation (A1)
attacks. Blockchain anchoring (§4.1's further step, closing cross-verifier
equivocation specifically) is intentionally omitted per the project's own
scope decision -- see PROTOTYPE-DESIGN.md.
"""
import datetime
import time

from . import crypto, merkle


class RegistryLog:
    def __init__(self, signing_key):
        self.sk = signing_key
        self.entries: list[dict] = []   # append-only; index == position in this list
        self._leaves: list[bytes] = []

    def append(self, id_: int, commitment_hex: str, epoch: int) -> dict:
        """Signs and appends a new entry. Returns the signed entry (including
        its log index). This is the ONLY way an entry becomes visible to a
        Querier reading the log -- an entry never passed to `append` is a
        "shadow" entry: real and signed, but invisible to anyone checking the
        log directly."""
        entry = {
            "index": len(self.entries),
            "id": id_,
            "commitment": commitment_hex,
            "epoch": epoch,
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        entry["signature"] = crypto.sign(self.sk, entry)
        self.entries.append(entry)
        self._leaves.append(merkle.leaf_hash(crypto.canonical_bytes(entry)))
        return entry

    def size(self) -> int:
        return len(self.entries)

    def sth(self) -> dict:
        root = merkle.mth(self._leaves)
        head = {
            "size": self.size(),
            "root": merkle.hex_(root),
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        head["signature"] = crypto.sign(self.sk, head)
        return head

    def entry(self, index: int) -> dict:
        return self.entries[index]

    def entries_for_id(self, id_: int) -> list[dict]:
        """Every logged entry for this id, in log order -- a Querier uses
        this (plus an inclusion proof for each) to determine the latest
        entry for itself, rather than trusting any party's claim of what's
        "current". See common/registry_log.py module docstring."""
        return [e for e in self.entries if e["id"] == id_]

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> list[str]:
        n = tree_size if tree_size is not None else self.size()
        proof = merkle.inclusion_proof(index, self._leaves[:n])
        return [merkle.hex_(h) for h in proof]

    def consistency_proof(self, old_size: int, new_size: int | None = None) -> list[str]:
        n = new_size if new_size is not None else self.size()
        proof = merkle.consistency_proof(old_size, self._leaves[:n])
        return [merkle.hex_(h) for h in proof]

    def root_at(self, tree_size: int) -> str:
        return merkle.hex_(merkle.mth(self._leaves[:tree_size]))
