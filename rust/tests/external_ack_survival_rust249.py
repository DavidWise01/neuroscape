#!/usr/bin/env python3
"""RUST-249: read-only exact-byte external ACK survival and withdrawal.

The archive contains copies of externally attested signed receipts, not proof
that an independent custodian maintains the originals. Frozen pins MUST be
held outside this archive before the acquisition. Missing versus altered
receipts are distinguished. All outcomes HOLD.
"""
import json
from pathlib import Path
from external_consumption_anchor_rust248 import reconcile, acknowledgment
from external_receipt_acquisition_rust238 import sha, MAX_BYTES
from pinned_endpoint_identity_rust239 import canonical
from key_rotation_rust182 import _verify

def _hex(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("RUST249_INVALID_"+label)

def inspect_archive(archive, frozen_ack_pins, signing_roots,
                    withdrawn_custodians=()):
    if (not isinstance(frozen_ack_pins,dict) or
        not isinstance(signing_roots,dict) or
        not isinstance(withdrawn_custodians,(list,tuple,set))):
        raise ValueError("RUST249_INVALID_INPUT")
    registered=set(signing_roots)
    withdrawn=set(withdrawn_custodians)
    if not all(isinstance(x,str) and x for x in registered|withdrawn):
        raise ValueError("RUST249_INVALID_CUSTODIAN")
    if not withdrawn<=registered:
        raise ValueError("RUST249_UNKNOWN_WITHDRAWN_CUSTODIAN")
    if set(frozen_ack_pins)!=registered:
        return _result("HOLD_RUST249_INCOMPLETE_FROZEN_PIN_REGISTRY",[],sorted(registered),[],[])
    for val in frozen_ack_pins.values():_hex(val,"FROZEN_ACK_PIN")
    for val in signing_roots.values():_hex(val,"KEY_ROOT")
    folder=Path(archive)
    valid=[];missing=[];altered=[];mismatched=[]
    for wid in sorted(registered):
        pin=frozen_ack_pins[wid]
        path=folder/(pin+".json")
        if not path.is_file():
            missing.append(wid)
            continue
        try:
            with path.open("rb") as f:raw=f.read(MAX_BYTES+1)
        except OSError:
            missing.append(wid)
            continue
        if len(raw)>MAX_BYTES or sha(raw)!=pin:
            altered.append(wid)
            continue
        try:
            envelope=json.loads(raw)
            if (not isinstance(envelope,dict) or
                set(envelope)!={"statement","public_key_pem","signature_b64"} or
                raw!=canonical(envelope)):
                raise ValueError("RUST249_NONCANONICAL_RECEIPT")
            doc=envelope["statement"]
            if not isinstance(doc,dict):
                raise ValueError("RUST249_INVALID_DOCUMENT")
            reconstructed=acknowledgment(doc["custodian_id"],doc["generation"],
                            doc["consumption_head_sha256"],
                            doc["minority_checkpoint_sha256"],
                            doc["previous_external_sha256"],doc["challenge_sha256"])
            if reconstructed!=doc or doc["custodian_id"]!=wid:
                raise ValueError("RUST249_CUSTODIAN_OR_SCHEMA_SUBSTITUTION")
            if not isinstance(envelope["public_key_pem"],str):
                raise ValueError("RUST249_INVALID_KEY")
            _verify(canonical(doc),envelope["signature_b64"],
                    envelope["public_key_pem"].encode("ascii"),signing_roots[wid])
            valid.append(envelope)
        except (ValueError,KeyError,TypeError):
            mismatched.append(wid)
    if altered:
        status="HOLD_RUST249_ALTERED_ARCHIVE_BYTES"
    elif mismatched:
        status="HOLD_RUST249_INVALID_ARCHIVED_ACK"
    elif missing:
        status="HOLD_RUST249_MISSING_ARCHIVED_ACK"
    elif withdrawn:
        status="HOLD_RUST249_WITHDRAWN_WITNESSES_HISTORICALLY_READABLE"
    else:
        status="HOLD_RUST249_INDEPENDENT_ARCHIVE_CUSTODY_UNPROVEN"
    return _result(status,valid,missing,altered,mismatched,withdrawn)

def reconcile_archives(local_path,expected_generation,expected_local_head,
                       frozen_minority_checkpoint,archive,frozen_ack_pins,
                       signing_roots,withdrawn_custodians=(),
                       previous_external_sha256="0"*64):
    snapshot=inspect_archive(archive,frozen_ack_pins,signing_roots,
                             withdrawn_custodians)
    if snapshot["status"] in (
        "HOLD_RUST249_INCOMPLETE_FROZEN_PIN_REGISTRY",
        "HOLD_RUST249_ALTERED_ARCHIVE_BYTES",
        "HOLD_RUST249_INVALID_ARCHIVED_ACK",
        "HOLD_RUST249_MISSING_ARCHIVED_ACK"):
        return snapshot
    result=reconcile(local_path,expected_generation,expected_local_head,
                     frozen_minority_checkpoint,
                     snapshot["verified_signed_acks"],signing_roots,
                     {wid:sha(canonical(x["statement"]))
                      for x in snapshot["verified_signed_acks"]
                      for wid in [x["statement"]["custodian_id"]]},
                     previous_external_sha256=previous_external_sha256)
    # IMPORTANT: outer byte pins are the independent comparison surface.
    # Do not interpret derived statement pins as another external custodian.
    return {**snapshot,"upstream_status":result["status"],
            "competing_external_histories":result["competing_external_histories"],
            "historical_minority_preserved":result["historical_minority_preserved"],
            "status":("HOLD_RUST249_WITHDRAWN_WITNESSES_HISTORICALLY_READABLE"
                      if withdrawn_custodians and result["status"]==
                      "HOLD_RUST248_INDEPENDENT_ACK_CUSTODY_UNPROVEN"
                      else result["status"])}

def _result(status,valid,missing,altered,mismatched,withdrawn=()):
    return {"status":status,"verified_signed_acks":valid,
            "missing_custodians":missing,"altered_custodians":altered,
            "invalid_custodians":mismatched,
            "withdrawn_custodians":sorted(withdrawn),
            "independent_custody_verified":False,
            "external_atomicity_verified":False,
            "recovery_authorized":False,"rejoin_authorized":False,
            "successor_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
