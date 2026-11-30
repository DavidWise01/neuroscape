#!/usr/bin/env python3
"""RUST-182 dual-signed Ed25519 key rotation; no self-issued custody claims.

Both keys sign the same canonical transition, binding run, source, ancestor,
nonce, key epoch and before/after pins. Public-key identity uses SPKI DER SHA256.
Trusted pins, historical replay/revocation sets are caller-provided and must
be established outside the transaction for independent-custody claims.
"""
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from verify_ed25519_rust181 import strict_b64

HEX64=re.compile(r"^[a-f0-9]{64}$")
COMMIT=re.compile(r"^[a-f0-9]{40}$")
SPKI_PREFIX=bytes.fromhex("302a300506032b6570032100")
FIELDS={"schema","run_id","source_commit","ancestor_sha256","nonce_sha256",
        "epoch_before","epoch_after","retiring_key_sha256","replacement_key_sha256"}

def _hash(value,name):
    if not isinstance(value,str) or not HEX64.fullmatch(value):
        raise ValueError("INVALID_"+name)

def transition(run_id,source_commit,ancestor_sha256,nonce_sha256,epoch_before,
               retiring_key_sha256,replacement_key_sha256):
    if not isinstance(run_id,str) or not re.fullmatch(r"[1-9][0-9]*",run_id):
        raise ValueError("INVALID_RUN_ID")
    if not isinstance(source_commit,str) or not COMMIT.fullmatch(source_commit):
        raise ValueError("INVALID_SOURCE_COMMIT")
    for name,value in (("ANCESTOR",ancestor_sha256),("NONCE",nonce_sha256),
                       ("RETIRING_PIN",retiring_key_sha256),
                       ("REPLACEMENT_PIN",replacement_key_sha256)):
        _hash(value,name)
    if retiring_key_sha256==replacement_key_sha256:
        raise ValueError("SAME_KEY_ROTATION")
    if type(epoch_before) is not int or epoch_before<0:
        raise ValueError("INVALID_EPOCH")
    return {"schema":"rust182-rotation-v1","run_id":run_id,
            "source_commit":source_commit,"ancestor_sha256":ancestor_sha256,
            "nonce_sha256":nonce_sha256,"epoch_before":epoch_before,
            "epoch_after":epoch_before+1,"retiring_key_sha256":retiring_key_sha256,
            "replacement_key_sha256":replacement_key_sha256}

def _verify(message,signature_b64,pem,expected_pin):
    if not isinstance(pem,bytes) or not pem.startswith(b"-----BEGIN PUBLIC KEY-----"):
        raise ValueError("INVALID_PUBLIC_KEY")
    signature=strict_b64(signature_b64,expected=64)
    with tempfile.TemporaryDirectory(prefix="rust182-") as tmp:
        d=Path(tmp);key=d/"key.pem";msg=d/"msg.bin";sig=d/"signature.bin"
        key.write_bytes(pem);msg.write_bytes(message);sig.write_bytes(signature)
        converted=subprocess.run(["openssl","pkey","-pubin","-in",str(key),
                                  "-pubout","-outform","DER"],capture_output=True)
        if converted.returncode!=0 or len(converted.stdout)!=44 or not converted.stdout.startswith(SPKI_PREFIX):
            raise ValueError("NOT_ED25519_PUBLIC_KEY")
        if hashlib.sha256(converted.stdout).hexdigest()!=expected_pin:
            raise ValueError("PUBLIC_KEY_SUBSTITUTION")
        checked=subprocess.run(["openssl","pkeyutl","-verify","-pubin","-inkey",
                                str(key),"-rawin","-in",str(msg),"-sigfile",str(sig)],
                               capture_output=True)
        if checked.returncode!=0:
            raise ValueError("ED25519_SIGNATURE_INVALID")

def qualify_rotation(document,retiring_signature,replacement_signature,
                     retiring_public_pem,replacement_public_pem,
                     previously_pinned_retiring_sha256,
                     expected_ancestor_sha256,expected_source_commit,
                     used_transition_sha256,revoked_key_sha256):
    if not isinstance(document,dict) or set(document)!=FIELDS:
        raise ValueError("INVALID_ROTATION_SCHEMA")
    expected=transition(document["run_id"],document["source_commit"],
                        document["ancestor_sha256"],document["nonce_sha256"],
                        document["epoch_before"],document["retiring_key_sha256"],
                        document["replacement_key_sha256"])
    if expected!=document:
        raise ValueError("NONCANONICAL_ROTATION")
    if document["source_commit"]!=expected_source_commit:
        raise ValueError("SOURCE_COMMIT_SUBSTITUTION")
    if document["ancestor_sha256"]!=expected_ancestor_sha256:
        raise ValueError("ROTATION_ANCESTOR_CONFLICT")
    _hash(previously_pinned_retiring_sha256,"PRIOR_KEY_PIN")
    if document["retiring_key_sha256"]!=previously_pinned_retiring_sha256:
        raise ValueError("RETIRING_KEY_NOT_PREPINNED")
    if not isinstance(used_transition_sha256,(list,set,tuple)) or not isinstance(revoked_key_sha256,(list,set,tuple)):
        raise ValueError("INVALID_HISTORY_OR_REVOCATIONS")
    for value in list(used_transition_sha256)+list(revoked_key_sha256):
        _hash(value,"HISTORY_ENTRY")
    t_hash=hashlib.sha256(canonical(document)).hexdigest()
    if t_hash in used_transition_sha256:
        raise ValueError("REPLAYED_ROTATION")
    if document["retiring_key_sha256"] in revoked_key_sha256:
        raise ValueError("REVOKED_RETIRING_KEY")
    if document["replacement_key_sha256"] in revoked_key_sha256:
        raise ValueError("REVOKED_REPLACEMENT_KEY")
    message=canonical(document)
    _verify(message,retiring_signature,retiring_public_pem,document["retiring_key_sha256"])
    _verify(message,replacement_signature,replacement_public_pem,document["replacement_key_sha256"])
    return {"status":"DUAL_SIGNATURES_VALID_CUSTODY_UNVERIFIED",
            "rotation_sha256":t_hash,
            "retiring_key_sha256":document["retiring_key_sha256"],
            "replacement_key_sha256":document["replacement_key_sha256"],
            "epoch_after":document["epoch_after"],
            "proposed_revoked_keys":sorted(set(revoked_key_sha256)|{document["retiring_key_sha256"]}),
            "independent_custody_verified":False,"rotation_finality_verified":False}
