#!/usr/bin/env python3
"""RUST-251: authenticated restoration-source claims and anti-laundering.

An attestation from a registered, separately pinned signing key binds exact
restored bytes and original checkpoint. Matching cryptographic claims are
NOT proof of independent beneficial control, physical custody or origin.
Always HOLD and never authorize restoration finality or recovery.
"""
from external_receipt_restoration_rust250 import verify_package
from external_receipt_acquisition_rust238 import sha
from pinned_endpoint_identity_rust239 import canonical
from key_rotation_rust182 import _verify

FIELDS={"schema","source_custodian_id","restoring_custodian_id",
        "receipt_custodian_id","original_receipt_sha256",
        "original_checkpoint_sha256","acquisition_challenge_sha256",
        "previous_provenance_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hash(value,label):
    if not isinstance(value,str) or len(value)!=64 or any(ch not in "0123456789abcdef" for ch in value):
        raise ValueError("RUST251_INVALID_"+label)

def source_statement(source_custodian_id,restoring_custodian_id,
                     receipt_custodian_id,original_receipt_sha256,
                     original_checkpoint_sha256,acquisition_challenge_sha256,
                     previous_provenance_sha256):
    identities=[source_custodian_id,restoring_custodian_id,receipt_custodian_id]
    if any(not isinstance(s,str) or not s or len(s)>80 for s in identities):
        raise ValueError("RUST251_INVALID_CUSTODIAN")
    if source_custodian_id==restoring_custodian_id:
        raise ValueError("RUST251_SELF_ATTESTED_SOURCE")
    for label,value in (("RECEIPT",original_receipt_sha256),
                        ("CHECKPOINT",original_checkpoint_sha256),
                        ("CHALLENGE",acquisition_challenge_sha256),
                        ("PARENT",previous_provenance_sha256)):
        _hash(value,label)
    return {"schema":"rust251-source-provenance-v1",
            "source_custodian_id":source_custodian_id,
            "restoring_custodian_id":restoring_custodian_id,
            "receipt_custodian_id":receipt_custodian_id,
            "original_receipt_sha256":original_receipt_sha256,
            "original_checkpoint_sha256":original_checkpoint_sha256,
            "acquisition_challenge_sha256":acquisition_challenge_sha256,
            "previous_provenance_sha256":previous_provenance_sha256}

def qualify(raw_receipt,receipt_custodian_id,original_receipt_pin,
            receipt_signing_root,original_checkpoint_pin,
            restoring_custodian_id,source_attestations,source_key_roots,
            frozen_attestation_pins,prior_provenance_sha256,
            consumed_acquisition_challenges=(),minimum_sources=2):
    for name,value in (("RECEIPT_PIN",original_receipt_pin),
                       ("CHECKPOINT",original_checkpoint_pin),
                       ("PREDECESSOR",prior_provenance_sha256)):
        _hash(value,name)
    if (not isinstance(source_attestations,list) or
        not isinstance(source_key_roots,dict) or
        not isinstance(frozen_attestation_pins,dict) or
        not isinstance(consumed_acquisition_challenges,(tuple,list,set)) or
        type(minimum_sources) is not int or minimum_sources<2):
        raise ValueError("RUST251_INVALID_INPUT")
    # The original raw bytes and historical receipt signer must match first.
    verified=verify_package(receipt_custodian_id,raw_receipt,
                            original_receipt_pin,receipt_signing_root)
    if verified["minority_checkpoint_sha256"]!=original_checkpoint_pin:
        return _hold("HOLD_RUST251_ORIGINAL_CHECKPOINT_CONFLICT",[])
    consumed=set(consumed_acquisition_challenges)
    for value in consumed:_hash(value,"CONSUMED_CHALLENGE")
    seen=set();seen_roots=set();reports=[]
    for signed in source_attestations:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST251_INVALID_SIGNED_ATTESTATION")
        statement=signed["statement"]
        if not isinstance(statement,dict) or set(statement)!=FIELDS:
            raise ValueError("RUST251_INVALID_ATTESTATION")
        expected=source_statement(
            statement["source_custodian_id"],statement["restoring_custodian_id"],
            statement["receipt_custodian_id"],statement["original_receipt_sha256"],
            statement["original_checkpoint_sha256"],
            statement["acquisition_challenge_sha256"],
            statement["previous_provenance_sha256"])
        if expected!=statement:
            raise ValueError("RUST251_NONCANONICAL_ATTESTATION")
        source=statement["source_custodian_id"]
        if source in seen or source not in source_key_roots:
            raise ValueError("RUST251_UNKNOWN_OR_DUPLICATE_SOURCE")
        seen.add(source)
        root=source_key_roots[source];_hash(root,"SOURCE_ROOT")
        if root in seen_roots:raise ValueError("RUST251_DUPLICATE_SIGNING_ROOT")
        seen_roots.add(root)
        challenge=statement["acquisition_challenge_sha256"]
        if challenge in consumed:raise ValueError("RUST251_REPLAYED_ACQUISITION_CHALLENGE")
        consumed.add(challenge)
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST251_INVALID_PUBLIC_KEY")
        _verify(canonical(statement),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),root)
        attestation_pin=sha(canonical(statement))
        reports.append({"source_custodian_id":source,
                        "original_receipt_sha256":statement["original_receipt_sha256"],
                        "original_checkpoint_sha256":statement["original_checkpoint_sha256"],
                        "restoring_custodian_id":statement["restoring_custodian_id"],
                        "receipt_custodian_id":statement["receipt_custodian_id"],
                        "previous_provenance_sha256":statement["previous_provenance_sha256"],
                        "attestation_sha256":attestation_pin,
                        "frozen_attestation_match":frozen_attestation_pins.get(source)==attestation_pin})
    if any(x["original_receipt_sha256"]!=original_receipt_pin or
           x["original_checkpoint_sha256"]!=original_checkpoint_pin or
           x["restoring_custodian_id"]!=restoring_custodian_id or
           x["receipt_custodian_id"]!=receipt_custodian_id for x in reports):
        status="HOLD_RUST251_SOURCE_RECEIPT_OR_CHECKPOINT_CONFLICT"
    elif any(x["previous_provenance_sha256"]!=prior_provenance_sha256 for x in reports):
        status="HOLD_RUST251_PROVENANCE_ANCESTRY_CONFLICT"
    elif len(reports)<minimum_sources:
        status="HOLD_RUST251_INSUFFICIENT_ATTESTATIONS"
    elif set(frozen_attestation_pins)!=seen:
        status="HOLD_RUST251_MISSING_FROZEN_ATTESTATION_PINS"
    elif any(not x["frozen_attestation_match"] for x in reports):
        status="HOLD_RUST251_ATTESTATION_REPIN_DETECTED"
    else:
        status="HOLD_RUST251_INDEPENDENT_SOURCE_CUSTODY_UNPROVEN"
    return _hold(status,reports)

def _hold(status,reports):
    return {"status":status,"source_attestations":reports,
            "original_receipt_verified":True,
            "independent_origin_verified":False,
            "independent_custody_verified":False,
            "restoration_finality_authorized":False,
            "recovery_authorized":False,
            "successor_authorized":False,
            "active_successors":[]}
