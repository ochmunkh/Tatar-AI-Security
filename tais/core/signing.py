"""Ed25519 signatures for AuthRecord: proves WHO approved the test (the sha256 seal only proves the file was not edited).

Model: the approver (client / CISO / you as owner of a lab) holds the private key; the tester's config pins the
approver's PUBLIC key (`auth_pubkey`). The signature covers the same canonical JSON the seal hashes, so changing
any field after signing invalidates it. Key distribution/trust is out of band — pin the key you were handed."""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tais.core.fsutil import private_dir, write_private
from tais.schemas.auth_record import AuthRecord


class SigningError(Exception):
    pass


def key_id(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def generate_keypair(directory, name: str = "approver") -> Tuple[Path, Path]:
    d = private_dir(directory)
    priv_p, pub_p = d / f"{name}.key.pem", d / f"{name}.pub.pem"
    if priv_p.exists() or pub_p.exists():
        raise SigningError(f"refusing to overwrite existing key files in {d}")
    k = Ed25519PrivateKey.generate()
    write_private(priv_p, k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()).decode())
    pub_p.write_bytes(k.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    return priv_p, pub_p


def load_private(path) -> Ed25519PrivateKey:
    try:
        k = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as e:
        raise SigningError(f"cannot read private key: {e}")
    if not isinstance(k, Ed25519PrivateKey):
        raise SigningError("not an Ed25519 private key")
    return k


def load_public(path) -> Ed25519PublicKey:
    try:
        k = serialization.load_pem_public_key(Path(path).read_bytes())
    except (OSError, ValueError) as e:
        raise SigningError(f"cannot read public key: {e}")
    if not isinstance(k, Ed25519PublicKey):
        raise SigningError("not an Ed25519 public key")
    return k


def sign(rec: AuthRecord, private_key_path) -> AuthRecord:
    k = load_private(private_key_path)
    sig = base64.b64encode(k.sign(rec.canonical_payload().encode("utf-8"))).decode()
    return rec.sealed().model_copy(update={"signature": sig, "signer_key_id": key_id(k.public_key())})


def verify(rec: AuthRecord, public_key_path) -> None:
    """Raises SigningError unless rec carries a valid signature made by exactly this public key."""
    if not rec.signature:
        raise SigningError("authorization is not signed")
    pub = load_public(public_key_path)
    if rec.signer_key_id != key_id(pub):
        raise SigningError(f"signed by key {rec.signer_key_id}, but the pinned key is {key_id(pub)}")
    try:
        pub.verify(base64.b64decode(rec.signature, validate=True), rec.canonical_payload().encode("utf-8"))
    except (InvalidSignature, ValueError):
        raise SigningError("signature does not match the record (edited after signing, or wrong key)")
