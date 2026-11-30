#!/usr/bin/env python3
"""RUST-183: append-only key revocation and rotation ancestry qualification.

The verifier accepts an existing ledger and a separately supplied prior
high-water pin. It does not write history, make irreversible revocations,
or assert independent custody. All signatures are verified by RUST-182.
"""
import hashlib
import json
import re
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import qualify_rotation, _hash, transition

GENESIS="0"*64
FIELDS={"sequence","previous_sha256","transition","retiring_signature",
        "replacement_signature","retiring_public_pem","replacement_public_pem"}
HEX64=re.compile(r"^[0-9a-f]{64}$")

def entry_digest(entry):
    return hashlib.sha256(canonical(entry)).hexdigest()

def verify_ledger(entries, genesis_key_sha256, pinned_count, pinned_head_sha256):
    _hash(genesis_key_sha256,"GENESIS_KEY")
    _hash(pinned_head_sha256,"PINNED_HEAD")
    if type(pinned_count) is not int or pinned_count<0:
        raise ValueError("INVALID_PINNED_COUNT")
    if not isinstance(entries,list) or not entries:
        raise ValueError("EMPTY_REVOCATION_LEDGER")
    if len(entries)<pinned_count:
        raise ValueError("LEDGER_ROLLBACK_BELOW_PIN")
    current=genesis_key_sha256
    revoked=set()
    seen_transitions=set()
    seen_nonces=set()
    previous=GENESIS
    last_run=0
    for index,entry in enumerate(entries):
        if not isinstance(entry,dict) or set(entry)!=FIELDS:
            raise ValueError("INVALID_LEDGER_ENTRY")
        if type(entry["sequence"]) is not int or entry["sequence"]!=index:
            raise ValueError("LEDGER_SEQUENCE_REWRITE")
        if entry["previous_sha256"]!=previous:
            raise ValueError("LEDGER_ANCESTRY_REWRITE")
        doc=entry["transition"]
        if not isinstance(doc,dict):
            raise ValueError("INVALID_TRANSITION")
        if doc.get("epoch_before")!=index or doc.get("epoch_after")!=index+1:
            raise ValueError("EPOCH_DISCONTINUITY")
        if not isinstance(doc.get("run_id"),str) or not re.fullmatch(r"[1-9][0-9]*",doc["run_id"]):
            raise ValueError("INVALID_RUN_ID")
        if int(doc["run_id"])<=last_run:
            raise ValueError("RUN_REPLAY_OR_BACKWARD")
        if doc.get("nonce_sha256") in seen_nonces:
            raise ValueError("ROTATION_NONCE_REPLAY")
        if doc.get("retiring_key_sha256")!=current:
            raise ValueError("RETIRED_KEY_RESURRECTION")
        if doc.get("replacement_key_sha256") in revoked or doc.get("replacement_key_sha256")==genesis_key_sha256:
            raise ValueError("REVOKED_KEY_RESURRECTION")
        from base64 import b64decode
        # Validate the actual dual signatures; do not trust claimed status.
        # PEM bytes are stored as strings for canonical JSON portability.
        old=entry["retiring_public_pem"]
        new=entry["replacement_public_pem"]
        if not isinstance(old,str) or not isinstance(new,str):
            raise ValueError("INVALID_LEDGER_PUBLIC_KEYS")
        result=qualify_rotation(doc,entry["retiring_signature"],entry["replacement_signature"],
                old.encode("ascii"),new.encode("ascii"),current,
                doc["ancestor_sha256"],doc["source_commit"],seen_transitions,revoked)
        seen_transitions.add(result["rotation_sha256"])
        seen_nonces.add(doc["nonce_sha256"])
        revoked.add(current)
        current=doc["replacement_key_sha256"]
        last_run=int(doc["run_id"])
        previous=entry_digest(entry)
        if index+1==pinned_count and previous!=pinned_head_sha256:
            raise ValueError("PINNED_HIGHWATER_REPLACED")
    if pinned_count==0 and pinned_head_sha256!=GENESIS:
        raise ValueError("INVALID_GENESIS_PIN")
    return {"status":"HOLD_REVOCATION_CUSTODY_UNVERIFIED",
            "records_verified":len(entries),
            "pinned_count":pinned_count,
            "head_sha256":previous,
            "current_key_sha256":current,
            "revoked_key_sha256":sorted(revoked),
            "independent_custody_verified":False,
            "revocation_finality_verified":False}

def append_candidate(existing, transition_doc, old_signature, new_signature,
                     old_public_pem, new_public_pem):
    """Return a new list, never mutate caller's existing ledger."""
    previous=entry_digest(existing[-1]) if existing else GENESIS
    entry={"sequence":len(existing),"previous_sha256":previous,
           "transition":transition_doc,
           "retiring_signature":old_signature,
           "replacement_signature":new_signature,
           "retiring_public_pem":old_public_pem,
           "replacement_public_pem":new_public_pem}
    return [*existing,entry]
