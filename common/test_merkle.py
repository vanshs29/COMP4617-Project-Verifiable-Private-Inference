import os
import random

from merkle import (
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    mth,
    verify_consistency,
    verify_inclusion,
)


def random_leaves(n):
    return [leaf_hash(os.urandom(8)) for _ in range(n)]


def test_inclusion():
    failures = 0
    for n in range(1, 40):
        leaves = random_leaves(n)
        root = mth(leaves)
        for i in range(n):
            proof = inclusion_proof(i, leaves)
            if not verify_inclusion(leaves[i], i, n, proof, root):
                print(f"INCLUSION FAIL n={n} i={i}")
                failures += 1
            # tamper: wrong leaf
            if verify_inclusion(leaf_hash(b"not it"), i, n, proof, root):
                print(f"INCLUSION FALSE POSITIVE (wrong leaf) n={n} i={i}")
                failures += 1
            # tamper: flipped proof element
            if proof:
                bad = list(proof)
                bad[0] = leaf_hash(b"garbage")
                if verify_inclusion(leaves[i], i, n, bad, root):
                    print(f"INCLUSION FALSE POSITIVE (tampered proof) n={n} i={i}")
                    failures += 1
    return failures


def test_consistency():
    failures = 0
    for n in range(1, 40):
        leaves = random_leaves(n)
        root_n = mth(leaves)
        for m in range(1, n + 1):
            root_m = mth(leaves[:m])
            proof = consistency_proof(m, leaves)
            if not verify_consistency(m, n, root_m, root_n, proof):
                print(f"CONSISTENCY FAIL m={m} n={n}")
                failures += 1
            # tamper: wrong root_m (simulate a forked/equivocating log)
            fake_root_m = mth(random_leaves(m))
            if m != n and verify_consistency(m, n, fake_root_m, root_n, proof):
                print(f"CONSISTENCY FALSE POSITIVE (forked root_m) m={m} n={n}")
                failures += 1
            # tamper: proof element flipped
            if proof:
                bad = list(proof)
                bad[-1] = leaf_hash(b"garbage")
                if verify_consistency(m, n, root_m, root_n, bad):
                    print(f"CONSISTENCY FALSE POSITIVE (tampered proof) m={m} n={n}")
                    failures += 1
    return failures


if __name__ == "__main__":
    f1 = test_inclusion()
    f2 = test_consistency()
    print(f"\ninclusion failures: {f1}")
    print(f"consistency failures: {f2}")
    print("ALL PASS" if f1 == 0 and f2 == 0 else "FAILURES PRESENT")
