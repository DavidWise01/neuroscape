#!/usr/bin/env python3
"""RUST-263: original exact-byte source-consumption receipt survival.

The read-only archive is keyed by an independently pre-frozen SHA-256 digest
of the complete signed envelope. The statement has a second original pin.
Withdrawal never deletes historical evidence; signatures do not demonstrate
independent control or independently retained highwater. Fail closed / HOLD.
"""
import json
from pathlib import Path
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from external_source_consumption_rust262 import receipt,qualify as qualify262
from key_rotation_rust182 import _verify

FIELDS={"statement","public_key_pem","signature_b64"}

def _hex(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST263_INVALID_"+label)

def inspect_archive(archive,frozen_envelope_pins,frozen_statement_pins,
                    witness_roots,withdrawn_witnesses=()):
    if (not isinstance(frozen_envelope_pins,dict) or
        not isinstance(frozen_statement_pins,dict) or
        not isinstance(witness_roots,dict) or
        not isinstance(withdrawn_witnesses,(tuple,list,set))):
        raise ValueError("RUST263_INVALID_INPUT")
    required=set(witness_roots)
    withdrawn=set(withdrawn_witnesses)
    if not withdrawn<=required:raise ValueError("RUST263_UNKNOWN_WITHDRAWN_WITNESS")
    if set(frozen_envelope_pins)!=required or set(frozen_statement_pins)!=required:
        return _hold("HOLD_RUST263_MISSING_ORIGINAL_OUTSIDE_PINS",[],[],[],[],withdrawn)
    if len(set(frozen_envelope_pins.values()))!=len(required):
        raise ValueError("RUST263_REUSED_FROZEN_ENVELOPE_PIN")
    verified=[];missing=[];altered=[];invalid=[]
    for wid in sorted(required):
        frozen_env=frozen_envelope_pins[wid]
        frozen_statement=frozen_statement_pins[wid]
        _hex(frozen_env,"ENVELOPE_PIN")
        _hex(frozen_statement,"STATEMENT_PIN")
        _hex(witness_roots[wid],"WITNESS_ROOT")
        path=Path(archive)/(frozen_env+".json")
        if not path.is_file():
            missing.append(wid);continue
        try:
            with path.open("rb") as stream:raw=stream.read(MAX_BYTES+1)
        except OSError:
            missing.append(wid);continue
        if len(raw)>MAX_BYTES or sha(raw)!=frozen_env:
            altered.append(wid);continue
        try:
            obj=json.loads(raw)
            if not isinstance(obj,dict) or set(obj)!=FIELDS or canonical(obj)!=raw:
                raise ValueError("RUST263_NONCANONICAL_SIGNED_ENVELOPE")
            d=obj["statement"]
            if not isinstance(d,dict) or set(d)!={
                "schema","witness_id","generation","consumption_head_sha256",
                "last_source_challenge_sha256","last_source_attestation_sha256",
                "original_envelope_sha256","previous_external_sha256",
                "issuance_challenge_sha256"}:
                raise ValueError("RUST263_INVALID_STATEMENT")
            exact=receipt(d["witness_id"],d["generation"],d["consumption_head_sha256"],
                d["last_source_challenge_sha256"],d["last_source_attestation_sha256"],
                d["original_envelope_sha256"],d["previous_external_sha256"],
                d["issuance_challenge_sha256"])
            if exact!=d or d["witness_id"]!=wid:
                raise ValueError("RUST263_WITNESS_SUBSTITUTION")
            if sha(canonical(d))!=frozen_statement:
                raise ValueError("RUST263_ORIGINAL_STATEMENT_PIN_CONFLICT")
            if not isinstance(obj["public_key_pem"],str):
                raise ValueError("RUST263_INVALID_SIGNING_KEY")
            _verify(canonical(d),obj["signature_b64"],
                    obj["public_key_pem"].encode("ascii"),witness_roots[wid])
            verified.append(obj)
        except (ValueError,TypeError,KeyError,UnicodeError):
            invalid.append(wid)
    if altered:status="HOLD_RUST263_CHANGED_OR_REPLACED_ARCHIVE_BYTES"
    elif invalid:status="HOLD_RUST263_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT"
    elif missing:status="HOLD_RUST263_MISSING_HISTORICAL_SOURCE_RECEIPT"
    elif withdrawn:status="HOLD_RUST263_WITHDRAWN_WITNESS_HISTORY_SURVIVES"
    else:status="HOLD_RUST263_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN"
    return _hold(status,verified,missing,altered,invalid,withdrawn)

def reconcile_archive(archive,consumption_ledger_path,frozen_envelope_pins,
                      frozen_statement_pins,witness_roots,expected_head_sha256,
                      expected_generation,withdrawn_witnesses=(),
                      previous_external_sha256="0"*64):
    archival=inspect_archive(archive,frozen_envelope_pins,frozen_statement_pins,
                             witness_roots,withdrawn_witnesses)
    if archival["status"] in (
        "HOLD_RUST263_MISSING_ORIGINAL_OUTSIDE_PINS",
        "HOLD_RUST263_CHANGED_OR_REPLACED_ARCHIVE_BYTES",
        "HOLD_RUST263_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT",
        "HOLD_RUST263_MISSING_HISTORICAL_SOURCE_RECEIPT"):
        return archival
    upstream=qualify262(consumption_ledger_path,archival["verified_envelopes"],
        witness_roots,frozen_statement_pins,expected_head_sha256,expected_generation,
        previous_external_sha256=previous_external_sha256,
        withdrawn_witnesses=withdrawn_witnesses)
    status=upstream["status"]
    if status in ("HOLD_RUST262_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN",
                  "HOLD_RUST262_WITHDRAWN_HISTORY_RETAINED"):
        status=("HOLD_RUST263_WITHDRAWN_WITNESS_HISTORY_SURVIVES"
                if withdrawn_witnesses else
                "HOLD_RUST263_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
    return {**archival,"status":status,"upstream_status":upstream["status"],
            "competing_external_heads":upstream["competing_external_heads"],
            "observed_local_head_sha256":upstream["observed_local_head_sha256"],
            "observed_local_generation":upstream["observed_local_generation"]}

def _hold(status,verified,missing,altered,invalid,withdrawn):
    return {"status":status,"verified_envelopes":verified,
            "missing_witnesses":missing,"altered_witnesses":altered,
            "invalid_witnesses":invalid,"withdrawn_witnesses":sorted(withdrawn),
            "independent_custody_verified":False,
            "external_finality_authorized":False,
            "recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}
