#!/usr/bin/env python3
"""RUST-181: Ed25519 verification against previously pinned public key bytes.

Uses OpenSSL pkeyutl -verify -rawin; never signs production messages, imports
private keys, or assumes external custody. Key pins must be obtained outside
the current response's controller and pinned before the challenge was issued.
"""
import base64
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from witness_challenge_rust180 import challenge

HEX64=re.compile(r"^[0-9a-f]{64}$")
def strict_b64(value, expected=None):
    if not isinstance(value,str):
        raise ValueError("INVALID_SIGNATURE_ENCODING")
    try:
        decoded=base64.b64decode(value,validate=True)
    except (ValueError,base64.binascii.Error) as exc:
        raise ValueError("INVALID_SIGNATURE_ENCODING") from exc
    if expected is not None and len(decoded)!=expected:
        raise ValueError("INVALID_SIGNATURE_LENGTH")
    return decoded

def verify_signed_challenge(challenge_doc, signature_b64, public_key_pem,
                            pinned_key_sha256, used_challenges,
                            pinned_source_commit, pinned_ancestor_sha256):
    keys=("run_id","source_commit","ancestor_sha256","trace_sha256","nonce_sha256")
    if not isinstance(challenge_doc,dict) or set(challenge_doc)!=set(keys)|{"schema"}:
        raise ValueError("INVALID_CHALLENGE_SCHEMA")
    if challenge(**{k:challenge_doc[k] for k in keys})!=challenge_doc:
        raise ValueError("NONCANONICAL_CHALLENGE")
    if challenge_doc["source_commit"]!=pinned_source_commit:
        raise ValueError("SOURCE_COMMIT_SUBSTITUTION")
    if challenge_doc["ancestor_sha256"]!=pinned_ancestor_sha256:
        raise ValueError("ANCESTOR_SUBSTITUTION")
    if not isinstance(pinned_key_sha256,str) or not HEX64.fullmatch(pinned_key_sha256):
        raise ValueError("INVALID_PUBLIC_KEY_PIN")
    if not isinstance(public_key_pem,(bytes,bytearray)) or not public_key_pem.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise ValueError("INVALID_PUBLIC_KEY")
    if not isinstance(used_challenges,(list,set,tuple)):
        raise ValueError("INVALID_REPLAY_HISTORY")
    msg=canonical(challenge_doc)
    challenge_hash=hashlib.sha256(msg).hexdigest()
    if challenge_hash in used_challenges:
        raise ValueError("CHALLENGE_ALREADY_USED")
    signature=strict_b64(signature_b64,expected=64)
    with tempfile.TemporaryDirectory(prefix="rust181-") as temp:
        d=Path(temp)
        key=d/"public.pem"
        data=d/"challenge.bin"
        sig=d/"signature.bin"
        key.write_bytes(public_key_pem)
        data.write_bytes(msg)
        sig.write_bytes(signature)
        # Convert PEM to canonical SubjectPublicKeyInfo DER so whitespace
        # changes cannot modify the pinned key identity.
        conversion=subprocess.run(["openssl","pkey","-pubin","-in",str(key),
                                   "-pubout","-outform","DER"],capture_output=True)
        if conversion.returncode!=0:
            raise ValueError("INVALID_PUBLIC_KEY")
        spki=conversion.stdout
        if len(spki)!=44 or spki[:12]!=bytes.fromhex("302a300506032b6570032100"):
            raise ValueError("NOT_ED25519_PUBLIC_KEY")
        actual_key_hash=hashlib.sha256(spki).hexdigest()
        if actual_key_hash!=pinned_key_sha256:
            raise ValueError("PUBLIC_KEY_SUBSTITUTION")
        result=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",str(key),
                               "-rawin","-in",str(data),"-sigfile",str(sig)],
                              capture_output=True)
        if result.returncode!=0:
            raise ValueError("ED25519_SIGNATURE_INVALID")
    return {"status":"SIGNATURE_VALID_CUSTODY_UNVERIFIED",
            "challenge_sha256":challenge_hash,
            "pinned_public_key_sha256":actual_key_hash,
            "signature_algorithm":"Ed25519",
            "independent_custody_verified":False,
            "rotation_finality_verified":False}
