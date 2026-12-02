#!/usr/bin/env python3
"""RUST-283: exact original external highwater consumption survival.

Read-only archived envelopes are addressed exclusively by original full
envelope SHA-256. Each statement has its own frozen digest and an exact
authenticated signing root. An archive's local validity is not proof of
independent external custody. Withdrawal does not expunge testimony.
No recovery, succession, finality, or branch selection is authorized.
"""
import json
from pathlib import Path
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from external_highwater_restoration_consumption_rust282 import checkpoint,qualify as qualify282
from key_rotation_rust182 import _verify

SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(v,label):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST283_INVALID_"+label)

def _result(status,verified,missing,changed,invalid,withdrawn):
    return {"status":status,"verified_envelopes":verified,
            "missing_witnesses":missing,"changed_witnesses":changed,
            "invalid_witnesses":invalid,"withdrawn_witnesses":sorted(withdrawn),
            "independent_custody_verified":False,
            "external_finality_authorized":False,
            "recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}

def inspect_archive(archive,frozen_envelope_pins,frozen_statement_pins,
                    signing_roots,withdrawn_witnesses=()):
    if not (isinstance(frozen_envelope_pins,dict) and
            isinstance(frozen_statement_pins,dict) and
            isinstance(signing_roots,dict) and
            isinstance(withdrawn_witnesses,(tuple,list,set))):
        raise ValueError("RUST283_INVALID_INPUT")
    expected=set(signing_roots);withdrawn=set(withdrawn_witnesses)
    if not withdrawn<=expected:
        raise ValueError("RUST283_UNKNOWN_WITHDRAWN_WITNESS")
    if set(frozen_envelope_pins)!=expected or set(frozen_statement_pins)!=expected:
        return _result("HOLD_RUST283_MISSING_FROZEN_ORIGINAL_PINS",
                       [],[],[],[],withdrawn)
    if len(set(frozen_envelope_pins.values()))!=len(expected):
        raise ValueError("RUST283_DUPLICATE_FROZEN_ENVELOPE_PIN")
    verified=[];missing=[];changed=[];invalid=[]
    for wid in sorted(expected):
        epin=frozen_envelope_pins[wid]
        spin=frozen_statement_pins[wid]
        _hex(epin,"ENVELOPE_PIN");_hex(spin,"STATEMENT_PIN")
        _hex(signing_roots[wid],"SIGNING_ROOT")
        target=Path(archive)/(epin+".json")
        if not target.is_file():
            missing.append(wid);continue
        try:
            with target.open("rb") as stream:raw=stream.read(MAX_BYTES+1)
        except OSError:
            missing.append(wid);continue
        if len(raw)>MAX_BYTES or sha(raw)!=epin:
            changed.append(wid);continue
        try:
            envelope=json.loads(raw)
            if (not isinstance(envelope,dict) or set(envelope)!=SIGNED
                or canonical(envelope)!=raw):
                raise ValueError("RUST283_NONCANONICAL_ENVELOPE")
            d=envelope["statement"]
            if not isinstance(d,dict) or set(d)!={
                "schema","witness_id","generation","ledger_head_sha256",
                "historical_witness_id","restoration_source_id",
                "original_envelope_sha256","source_claim_sha256",
                "consumed_challenge_sha256","previous_external_sha256",
                "checkpoint_challenge_sha256"}:
                raise ValueError("RUST283_INVALID_CHECKPOINT")
            canonical_doc=checkpoint(d["witness_id"],d["generation"],
                d["ledger_head_sha256"],d["historical_witness_id"],
                d["restoration_source_id"],d["original_envelope_sha256"],
                d["source_claim_sha256"],d["consumed_challenge_sha256"],
                d["previous_external_sha256"],d["checkpoint_challenge_sha256"])
            if d!=canonical_doc or d["witness_id"]!=wid:
                raise ValueError("RUST283_HISTORICAL_WITNESS_SUBSTITUTED")
            if sha(canonical(d))!=spin:
                raise ValueError("RUST283_FROZEN_STATEMENT_CHANGED")
            if not isinstance(envelope["public_key_pem"],str):
                raise ValueError("RUST283_INVALID_PUBLIC_KEY")
            _verify(canonical(d),envelope["signature_b64"],
                envelope["public_key_pem"].encode("ascii"),signing_roots[wid])
            verified.append(envelope)
        except (ValueError,TypeError,KeyError,UnicodeError):
            invalid.append(wid)
    if changed:
        status="HOLD_RUST283_CHANGED_OR_REPLACED_ENVELOPE_BYTES"
    elif invalid:
        status="HOLD_RUST283_INVALID_ARCHIVED_SIGNATURE_OR_STATEMENT"
    elif missing:
        status="HOLD_RUST283_MISSING_HISTORICAL_HIGHWATER_RECEIPT"
    elif withdrawn:
        status="HOLD_RUST283_WITHDRAWN_WITNESS_SIGNATURE_SURVIVES"
    else:
        status="HOLD_RUST283_INDEPENDENT_HIGHWATER_CUSTODY_UNPROVEN"
    return _result(status,verified,missing,changed,invalid,withdrawn)

def reconcile(archive,ledger_path,frozen_envelope_pins,frozen_statement_pins,
              signing_roots,expected_head_sha256,expected_generation,
              withdrawn_witnesses=(),previous_external_sha256="0"*64):
    archive_state=inspect_archive(archive,frozen_envelope_pins,
        frozen_statement_pins,signing_roots,withdrawn_witnesses)
    if archive_state["status"] in (
        "HOLD_RUST283_MISSING_FROZEN_ORIGINAL_PINS",
        "HOLD_RUST283_CHANGED_OR_REPLACED_ENVELOPE_BYTES",
        "HOLD_RUST283_INVALID_ARCHIVED_SIGNATURE_OR_STATEMENT",
        "HOLD_RUST283_MISSING_HISTORICAL_HIGHWATER_RECEIPT"):
        return archive_state
    base=qualify282(ledger_path,archive_state["verified_envelopes"],
        signing_roots,frozen_statement_pins,
        expected_head_sha256,expected_generation,
        previous_external_sha256=previous_external_sha256,
        withdrawn_witnesses=withdrawn_witnesses)
    status=base["status"]
    if status in ("HOLD_RUST282_INDEPENDENT_EXTERNAL_CUSTODY_UNPROVEN",
                  "HOLD_RUST282_WITHDRAWN_WITNESS_HISTORY_RETAINED"):
        status=("HOLD_RUST283_WITHDRAWN_WITNESS_SIGNATURE_SURVIVES"
                if withdrawn_witnesses else
                "HOLD_RUST283_INDEPENDENT_HIGHWATER_CUSTODY_UNPROVEN")
    return {**archive_state,"status":status,
            "predecessor_status":base["status"],
            "competing_external_heads":base["competing_external_heads"],
            "observed_local_head_sha256":base["observed_local_head_sha256"],
            "observed_local_generation":base["observed_local_generation"]}
