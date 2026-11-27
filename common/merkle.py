"""An append-only Merkle log, RFC 6962 style (the same tree-hashing scheme
Certificate Transparency uses) -- gives Signed Tree Heads, inclusion proofs,
and consistency proofs with no external log service needed.

Leaf hash:  H(0x00 || data)
Node hash:  H(0x01 || left || right)

`leaves` throughout is a list of already-leaf-hashed values (apply
`leaf_hash` before calling into this module). All proof generation and
verification here is a direct, tested implementation of RFC 6962 section
2.1's MTH/PATH/PROOF algorithms.
"""
import hashlib


def _h(*parts: bytes) -> bytes:
    hasher = hashlib.sha256()
    for p in parts:
        hasher.update(p)
    return hasher.digest()


def leaf_hash(data: bytes) -> bytes:
    return _h(b"\x00", data)


def _k(n: int) -> int:
    """Largest power of two strictly smaller than n (n > 1)."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(leaves: list[bytes]) -> bytes:
    """Merkle Tree Hash over a list of leaf hashes."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _k(n)
    return _h(b"\x01", mth(leaves[:k]), mth(leaves[k:]))


def inclusion_proof(index: int, leaves: list[bytes]) -> list[bytes]:
    """Audit path for leaf `index` (0-based) in the tree over `leaves`."""

    def path(m: int, d: list[bytes]) -> list[bytes]:
        n = len(d)
        if n == 1:
            return []
        k = _k(n)
        if m < k:
            return path(m, d[:k]) + [mth(d[k:])]
        else:
            return path(m - k, d[k:]) + [mth(d[:k])]

    return path(index, leaves)


def verify_inclusion(leaf: bytes, index: int, tree_size: int, audit_path: list[bytes], root: bytes) -> bool:
    """Recompute the root from `leaf` + `audit_path` and compare to `root`."""

    def recompute(m: int, n: int, path: list[bytes]) -> bytes | None:
        if n == 1:
            return leaf if m == 0 else None
        if not path:
            return None
        k = _k(n)
        if m < k:
            sub = recompute(m, k, path[:-1])
            if sub is None:
                return None
            return _h(b"\x01", sub, path[-1])
        else:
            sub = recompute(m - k, n - k, path[:-1])
            if sub is None:
                return None
            return _h(b"\x01", path[-1], sub)

    if not (0 <= index < tree_size):
        return False
    computed = recompute(index, tree_size, audit_path)
    return computed == root


def consistency_proof(m: int, leaves: list[bytes]) -> list[bytes]:
    """Proof that the first `m` leaves of `leaves` (size n) are a prefix of it."""

    def subproof(m: int, d: list[bytes], b: bool) -> list[bytes]:
        n = len(d)
        if m == n:
            return [] if b else [mth(d)]
        k = _k(n)
        if m <= k:
            return subproof(m, d[:k], b) + [mth(d[k:])]
        else:
            return subproof(m - k, d[k:], False) + [mth(d[:k])]

    n = len(leaves)
    if m == n:
        return []
    return subproof(m, leaves, True)


def verify_consistency(m: int, n: int, root_m: bytes, root_n: bytes, proof: list[bytes]) -> bool:
    """Verify a consistency proof produced by `consistency_proof`.

    Reconstructs BOTH the m-prefix root and the n root from the proof and
    checks each against the externally supplied value -- not just root_n.
    At each level, the m-prefix either lies entirely inside the left
    k-sized child (m <= k) or spans both children (m > k); the subtree
    that the m-prefix does *not* touch is taken as a trusted proof element
    (its correctness is only established transitively, by both
    reconstructed roots matching what the caller already holds), while the
    subtree it does touch is recursed into for both its own prefix-root and
    full-root. See common/test_merkle.py for the exhaustive round-trip +
    tamper tests this was validated against (an earlier, single-chain
    version of this function passed root_n-only checks while silently
    accepting a forged root_m whenever the split didn't land exactly on
    m -- i.e. for most m).
    """
    if m == n:
        return root_m == root_n and proof == []
    if m == 0:
        return True
    if m > n:
        return False

    idx = [0]

    def next_hash() -> bytes | None:
        if idx[0] >= len(proof):
            return None
        h = proof[idx[0]]
        idx[0] += 1
        return h

    def unwind(m: int, n: int, b: bool) -> tuple[bytes, bytes] | None:
        if m == n:
            value = root_m if b else next_hash()
            if value is None:
                return None
            return value, value
        k = _k(n)
        if m <= k:
            left = unwind(m, k, b)
            if left is None:
                return None
            lm, ln = left
            right_hash = next_hash()
            if right_hash is None:
                return None
            return lm, _h(b"\x01", ln, right_hash)
        else:
            right = unwind(m - k, n - k, False)
            if right is None:
                return None
            rm, rn = right
            left_hash = next_hash()
            if left_hash is None:
                return None
            return _h(b"\x01", left_hash, rm), _h(b"\x01", left_hash, rn)

    result = unwind(m, n, True)
    if result is None:
        return False
    final_m, final_n = result
    return final_m == root_m and final_n == root_n and idx[0] == len(proof)


def hex_(b: bytes) -> str:
    return b.hex()


def unhex(s: str) -> bytes:
    return bytes.fromhex(s)
