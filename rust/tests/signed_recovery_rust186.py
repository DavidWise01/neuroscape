#!/usr/bin/env python3
"""RUST-186: authenticated high-water handoff to a recovery process.

Checkpoints are Ed25519-signed but their provenance is caller supplied. A
trusted public-key fingerprint AND independently retained minimum checkpoint
pin are required to detect coordinated replacement by a different key or
rolling ledger and checkpoint back together. Verification does not establish
who owns the private key, or external custody.
"""
import hashlib
import json
from pathlib import Path
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash, _verify
from atomic_revocation_rust184 import recover
from revocation_ledger_rust183 import GENESIS

FIELDS={"schema","custodian_id","sequence","records","head_sha256",
        "genesis_key_sha256","parent_checkpoint_sha256","nonce_sha256"}
SCHEMA="rust186-signed-highwater-v1"

def checkpoint(custodian_id,sequence,records,head_sha256,
               genesis_key_sha256,parent_checkpoint_sha256,nonce_sha256):
    if not isinstance(custodian_id,str) or not custodian_id.strip():
        raise ValueError("INVALID_CUSTODIAN_ID")
    if type(sequence) is not int or sequence<1:
        raise ValueError("INVALID_CHECKPOINT_SEQUENCE")
    if type(records) is not int or records<1:
        raise ValueError("INVALID_CHECKPOINT_COUNT")
    for name,value in (("HEAD",head_sha256),("GENESIS",genesis_key_sha256),
                       ("NONCE",nonce_sha256)):
        _hash(value,name)
    if parent_checkpoint_sha256 is not None:
        _hash(parent_checkpoint_sha256,"PARENT_CHECKPOINT")
    if records==0 and head_sha256!=GENESIS:
        raise ValueError("INVALID_GENESIS")
    return {"schema":SCHEMA,"custodian_id":custodian_id,"sequence":sequence,
            "records":records,"head_sha256":head_sha256,
            "genesis_key_sha256":genesis_key_sha256,
            "parent_checkpoint_sha256":parent_checkpoint_sha256,
            "nonce_sha256":nonce_sha256}

def verify_attestation(document,signature_b64,public_key_pem,trusted_key_sha256,
                       trusted_minimum_checkpoint_sha256=None,previous_checkpoint=None):
    if not isinstance(document,dict) or set(document)!=FIELDS:
        raise ValueError("INVALID_CHECKPOINT_SCHEMA")
    expected=checkpoint(document["custodian_id"],document["sequence"],
                        document["records"],document["head_sha256"],
                        document["genesis_key_sha256"],document["parent_checkpoint_sha256"],
                        document["nonce_sha256"])
    if document!=expected:
        raise ValueError("NONCANONICAL_CHECKPOINT")
    _hash(trusted_key_sha256,"TRUSTED_CUSTODIAN_KEY")
    digest=hashlib.sha256(canonical(document)).hexdigest()
    if previous_checkpoint is not None:
        if not isinstance(previous_checkpoint,dict) or set(previous_checkpoint)!=FIELDS:
            raise ValueError("INVALID_PREVIOUS_CHECKPOINT")
        prior=checkpoint(previous_checkpoint["custodian_id"],previous_checkpoint["sequence"],
                         previous_checkpoint["records"],previous_checkpoint["head_sha256"],
                         previous_checkpoint["genesis_key_sha256"],previous_checkpoint["parent_checkpoint_sha256"],
                         previous_checkpoint["nonce_sha256"])
        if prior!=previous_checkpoint:
            raise ValueError("NONCANONICAL_PREVIOUS_CHECKPOINT")
        if document["parent_checkpoint_sha256"]!=hashlib.sha256(canonical(prior)).hexdigest():
            raise ValueError("CHECKPOINT_ANCESTRY_REWRITE")
        if document["sequence"]!=prior["sequence"]+1 or document["records"]<prior["records"]:
            raise ValueError("CHECKPOINT_ROLLBACK")
        if document["custodian_id"]!=prior["custodian_id"] or document["genesis_key_sha256"]!=prior["genesis_key_sha256"]:
            raise ValueError("CUSTODIAN_OR_GENESIS_SUBSTITUTION")
    if trusted_minimum_checkpoint_sha256 is not None:
        _hash(trusted_minimum_checkpoint_sha256,"TRUSTED_MINIMUM_CHECKPOINT")
        if previous_checkpoint is None:
            if digest!=trusted_minimum_checkpoint_sha256:
                raise ValueError("COORDINATED_CHECKPOINT_REPLACEMENT")
        elif hashlib.sha256(canonical(previous_checkpoint)).hexdigest()!=trusted_minimum_checkpoint_sha256:
            raise ValueError("COORDINATED_PREVIOUS_CHECKPOINT_REPLACEMENT")
    _verify(canonical(document),signature_b64,public_key_pem,trusted_key_sha256)
    return {"status":"SIGNED_CHECKPOINT_VALID_PROVENANCE_UNVERIFIED",
            "checkpoint_sha256":digest,"records":document["records"],
            "independent_custody_verified":False}

def recover_signed(ledger_path,document,signature_b64,public_key_pem,
                   trusted_key_sha256,trusted_minimum_checkpoint_sha256=None,
                   previous_checkpoint=None):
    attestation=verify_attestation(document,signature_b64,public_key_pem,
                   trusted_key_sha256,trusted_minimum_checkpoint_sha256,previous_checkpoint)
    outcome=recover(ledger_path,document["genesis_key_sha256"],
                    document["records"],document["head_sha256"])
    outcome["signed_checkpoint_sha256"]=attestation["checkpoint_sha256"]
    outcome["checkpoint_provenance"]="signature_authenticated_key_owner_unverified"
    outcome["independent_custody_verified"]=False
    outcome["external_rollback_protection_verified"]=False
    return outcome
