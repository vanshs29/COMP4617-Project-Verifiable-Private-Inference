"""Ed25519 signing helpers for Data Holder / Model Owner registry entries."""
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PrivateFormat,
    PublicFormat,
    NoEncryption,
)


def generate_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    sk = Ed25519PrivateKey.generate()
    return sk, sk.public_key()


def canonical_bytes(obj) -> bytes:
    """Deterministic encoding of a JSON-able object for signing/hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign(sk: Ed25519PrivateKey, obj) -> str:
    return sk.sign(canonical_bytes(obj)).hex()


def verify(pk: Ed25519PublicKey, obj, signature_hex: str) -> bool:
    try:
        pk.verify(bytes.fromhex(signature_hex), canonical_bytes(obj))
        return True
    except Exception:
        return False


def pubkey_hex(pk: Ed25519PublicKey) -> str:
    return pk.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def pubkey_from_hex(h: str) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(h))
