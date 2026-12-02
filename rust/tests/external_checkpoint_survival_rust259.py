#!/usr/bin/env python3
"""RUST-259 — exact-byte external checkpoint survival and custody withdrawal.

The original, frozen checkpoint envelope digest and statement digest are
two distinct pins. The local archive is read-only in this module. Withdrawal
does not erase testimony or count as current endorsement. A coherent local
rewrite is detectable only while externally held pins stay fixed. All HOLD.
"""
import json
from pathlib import Path
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from external_minority_checkpoint_rust258 import checkpoint,qualify as qualify258,GENESIS
from key_rotation_rust182 import _verify

ENVELOPE={"statement","public_key_pem","signature_b64"}

def _hex(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST259_INVALID_"+label)

def inspect_archive(archive,frozen_envelope_pins,frozen_statement_pins,
                    witness_key_roots,withdrawn_witnesses=()):
    if (not isinstance(frozen_envelope_pins,dict) or
        not isinstance(frozen_statement_pins,dict) or
        not isinstance(witness_key_roots,dict) or
        not isinstance(withdrawn_witnesses,(tuple,list,set))):
        raise ValueError("RUST259_INVALID_INPUT")
    expected=set(witness_key_roots)
    withdrawn=set(withdrawn_witnesses)
    if not withdrawn<=expected:raise ValueError("RUST259_UNKNOWN_WITHDRAWN_WITNESS")
    if set(frozen_envelope_pins)!=expected or set(frozen_statement_pins)!=expected:
        return _result("HOLD_RUST259_MISSING_ORIGINAL_OUTSIDE_PINS",[],[],[],[],withdrawn)
    seen_envelope_pins=set()
    for wid in sorted(expected):
        for label,pins in (("ENVELOPE",frozen_envelope_pins),
                           ("STATEMENT",frozen_statement_pins)):
            _hex(pins[wid],label)
        if frozen_envelope_pins[wid] in seen_envelope_pins:
            raise ValueError("RUST259_SHARED_FROZEN_ENVELOPE_PIN")
        seen_envelope_pins.add(frozen_envelope_pins[wid])
        _hex(witness_key_roots[wid],"WITNESS_KEY_ROOT")
    verified=[];missing=[];altered=[];invalid=[]
    root=Path(archive)
    for wid in sorted(expected):
        path=root/(frozen_envelope_pins[wid]+".json")
        if not path.is_file():
            missing.append(wid);continue
        try:
            with path.open("rb") as stream:raw=stream.read(MAX_BYTES+1)
        except OSError:
            missing.append(wid);continue
        if len(raw)>MAX_BYTES or sha(raw)!=frozen_envelope_pins[wid]:
            altered.append(wid);continue
        try:
            signed=json.loads(raw)
            if (not isinstance(signed,dict) or set(signed)!=ENVELOPE or
                canonical(signed)!=raw):
                raise ValueError("RUST259_NONCANONICAL_ENVELOPE")
            d=signed["statement"]
            if not isinstance(d,dict) or set(d)!={
                "schema","witness_id","generation","ledger_head_sha256",
                "last_challenge_sha256","minority_branches_sha256",
                "original_epoch_history_sha256","previous_external_checkpoint_sha256",
                "checkpoint_challenge_sha256"}:
                raise ValueError("RUST259_INVALID_STATEMENT")
            rebuilt=checkpoint(d["witness_id"],d["generation"],d["ledger_head_sha256"],
                d["last_challenge_sha256"],d["minority_branches_sha256"],
                d["original_epoch_history_sha256"],
                d["previous_external_checkpoint_sha256"],
                d["checkpoint_challenge_sha256"])
            if rebuilt!=d or d["witness_id"]!=wid:
                raise ValueError("RUST259_WITNESS_SUBSTITUTION")
            if sha(canonical(d))!=frozen_statement_pins[wid]:
                raise ValueError("RUST259_FROZEN_STATEMENT_CONFLICT")
            if not isinstance(signed["public_key_pem"],str):
                raise ValueError("RUST259_INVALID_PUBLIC_KEY")
            _verify(canonical(d),signed["signature_b64"],
                    signed["public_key_pem"].encode("ascii"),witness_key_roots[wid])
            verified.append(signed)
        except (ValueError,KeyError,TypeError,UnicodeError):
            invalid.append(wid)
    if altered:status="HOLD_RUST259_ALTERED_OR_REPLACED_ARCHIVE_BYTES"
    elif invalid:status="HOLD_RUST259_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT"
    elif missing:status="HOLD_RUST259_MISSING_HISTORICAL_CHECKPOINT"
    elif withdrawn:status="HOLD_RUST259_WITHDRAWN_HISTORICAL_TESTIMONY_RETAINED"
    else:status="HOLD_RUST259_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN"
    return _result(status,verified,missing,altered,invalid,withdrawn)

def reconcile_archive(archive,ledger_path,rust256_args,frozen_envelope_pins,
                      frozen_statement_pins,witness_key_roots,
                      expected_ledger_head_sha256,expected_generation,
                      withdrawn_witnesses=(),
                      previous_external_checkpoint_sha256=GENESIS):
    observation=inspect_archive(archive,frozen_envelope_pins,
                                frozen_statement_pins,witness_key_roots,
                                withdrawn_witnesses)
    if observation["status"] in (
        "HOLD_RUST259_MISSING_ORIGINAL_OUTSIDE_PINS",
        "HOLD_RUST259_ALTERED_OR_REPLACED_ARCHIVE_BYTES",
        "HOLD_RUST259_ARCHIVED_SIGNATURE_OR_STATEMENT_CONFLICT",
        "HOLD_RUST259_MISSING_HISTORICAL_CHECKPOINT"):
        return observation
    # Preserve original frozen statement commitments. Never derive outside
    # commitments from the currently read or reconstructed local ledger.
    predecessor=qualify258(ledger_path,rust256_args,
        observation["verified_envelopes"],witness_key_roots,
        frozen_statement_pins,expected_ledger_head_sha256,
        expected_generation,
        previous_external_checkpoint_sha256=previous_external_checkpoint_sha256)
    status=predecessor["status"]
    if status=="HOLD_RUST258_INDEPENDENT_CHECKPOINT_CUSTODY_UNPROVEN":
        status=("HOLD_RUST259_WITHDRAWN_HISTORICAL_TESTIMONY_RETAINED"
                if withdrawn_witnesses else
                "HOLD_RUST259_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN")
    return {**observation,"status":status,
            "upstream_status":predecessor["status"],
            "competing_historical_branches":predecessor["competing_historical_branches"],
            "competing_checkpoint_heads":predecessor["competing_checkpoint_heads"],
            "local_head_sha256":predecessor["local_head_sha256"],
            "local_generation":predecessor["local_generation"]}

def _result(status,verified,missing,altered,invalid,withdrawn):
    return {"status":status,"verified_envelopes":verified,
            "missing_witnesses":missing,"altered_witnesses":altered,
            "invalid_witnesses":invalid,
            "withdrawn_witnesses":sorted(withdrawn),
            "independent_custody_verified":False,
            "recovery_authorized":False,"rejoin_authorized":False,
            "successor_authorized":False,"active_successors":[]}
