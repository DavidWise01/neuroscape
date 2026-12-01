#!/usr/bin/env python3
"""RUST-252: signed custody-separation claim qualification, always HOLD.

Source controls and channel/device separation are CLAIMED attributes; local
proof of distinct keys, controller identifiers, and channels cannot establish
independent beneficial ownership, acquisition origin, or physical isolation.
Historical outside pins must precede the candidate evidence.
"""
from pinned_endpoint_identity_rust239 import canonical
from external_receipt_acquisition_rust238 import sha
from key_rotation_rust182 import _verify
from restoration_source_provenance_rust251 import qualify as source_qualify

FIELDS={"schema","source_custodian_id","controller_commitment_sha256",
        "device_commitment_sha256","acquisition_channel_sha256",
        "source_attestation_sha256","historical_anchor_sha256",
        "challenge_sha256"}
SIGNED={"statement","public_key_pem","signature_b64"}

def _hex(v,label):
    if not isinstance(v,str) or len(v)!=64 or any(c not in "0123456789abcdef" for c in v):
        raise ValueError("RUST252_INVALID_"+label)

def custody_claim(source_custodian_id,controller_commitment_sha256,
                  device_commitment_sha256,acquisition_channel_sha256,
                  source_attestation_sha256,historical_anchor_sha256,challenge_sha256):
    if not isinstance(source_custodian_id,str) or not source_custodian_id:
        raise ValueError("RUST252_INVALID_SOURCE")
    for name,v in (("CONTROLLER",controller_commitment_sha256),
                   ("DEVICE",device_commitment_sha256),
                   ("CHANNEL",acquisition_channel_sha256),
                   ("SOURCE_ATTESTATION",source_attestation_sha256),
                   ("HISTORICAL_ANCHOR",historical_anchor_sha256),
                   ("CHALLENGE",challenge_sha256)):
        _hex(v,name)
    return {"schema":"rust252-custody-separation-claim-v1",
            "source_custodian_id":source_custodian_id,
            "controller_commitment_sha256":controller_commitment_sha256,
            "device_commitment_sha256":device_commitment_sha256,
            "acquisition_channel_sha256":acquisition_channel_sha256,
            "source_attestation_sha256":source_attestation_sha256,
            "historical_anchor_sha256":historical_anchor_sha256,
            "challenge_sha256":challenge_sha256}

def qualify(source_args,signed_claims,source_signing_roots,
            frozen_claim_pins,frozen_historical_anchor,
            consumed_challenges=(),required=2):
    _hex(frozen_historical_anchor,"FROZEN_ANCHOR")
    if (not isinstance(source_args,dict) or not isinstance(signed_claims,list) or
        not isinstance(source_signing_roots,dict) or
        not isinstance(frozen_claim_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set)) or
        type(required) is not int or required<2):
        raise ValueError("RUST252_INVALID_INPUT")
    upstream=source_qualify(**source_args)
    expected_sources={r["source_custodian_id"]:r["attestation_sha256"]
                      for r in upstream["source_attestations"]}
    consumed=set(consumed_challenges)
    for c in consumed:_hex(c,"CONSUMED_CHALLENGE")
    ids=set();roots=set();claims=[];controllers={};channels={};devices={}
    for signed in signed_claims:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST252_INVALID_SIGNED_CLAIM")
        d=signed["statement"]
        if not isinstance(d,dict) or set(d)!=FIELDS:
            raise ValueError("RUST252_INVALID_CLAIM_SCHEMA")
        expected=custody_claim(d["source_custodian_id"],d["controller_commitment_sha256"],
            d["device_commitment_sha256"],d["acquisition_channel_sha256"],
            d["source_attestation_sha256"],d["historical_anchor_sha256"],
            d["challenge_sha256"])
        if expected!=d:raise ValueError("RUST252_NONCANONICAL_CLAIM")
        source=d["source_custodian_id"]
        if source in ids or source not in source_signing_roots or source not in expected_sources:
            raise ValueError("RUST252_DUPLICATE_OR_UNKNOWN_SOURCE")
        ids.add(source)
        root=source_signing_roots[source];_hex(root,"SOURCE_KEY_ROOT")
        if root in roots:raise ValueError("RUST252_REUSED_SIGNING_ROOT")
        roots.add(root)
        if d["challenge_sha256"] in consumed:raise ValueError("RUST252_REPLAYED_CHALLENGE")
        consumed.add(d["challenge_sha256"])
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST252_INVALID_PUBLIC_KEY")
        _verify(canonical(d),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),root)
        pin=sha(canonical(d))
        claims.append({"source_custodian_id":source,
            "controller_sha256":d["controller_commitment_sha256"],
            "device_sha256":d["device_commitment_sha256"],
            "channel_sha256":d["acquisition_channel_sha256"],
            "attestation_sha256":d["source_attestation_sha256"],
            "historical_anchor_sha256":d["historical_anchor_sha256"],
            "claim_sha256":pin})
        for collection,key in ((controllers,"controller_commitment_sha256"),
                               (devices,"device_commitment_sha256"),
                               (channels,"acquisition_channel_sha256")):
            collection.setdefault(d[key],[]).append(source)
    conflicts={name:[sorted(x) for x in mapping.values() if len(x)>1]
               for name,mapping in (("controllers",controllers),
                                    ("devices",devices),("channels",channels))}
    if upstream["status"]!="HOLD_RUST251_INDEPENDENT_SOURCE_CUSTODY_UNPROVEN":
        status="HOLD_RUST252_SOURCE_PROVENANCE_UNQUALIFIED"
    elif any(r["attestation_sha256"]!=expected_sources[r["source_custodian_id"]]
             for r in claims):
        status="HOLD_RUST252_SOURCE_ATTESTATION_SUBSTITUTION"
    elif any(r["historical_anchor_sha256"]!=frozen_historical_anchor for r in claims):
        status="HOLD_RUST252_HISTORICAL_ANCHOR_CONFLICT"
    elif conflicts["controllers"]:
        status="HOLD_RUST252_COMMON_CONTROLLER_CLAIM"
    elif conflicts["devices"]:
        status="HOLD_RUST252_SHARED_DEVICE_CLAIM"
    elif conflicts["channels"]:
        status="HOLD_RUST252_DUPLICATED_ACQUISITION_CHANNEL"
    elif len(claims)<required or ids!=set(expected_sources):
        status="HOLD_RUST252_INCOMPLETE_SEPARATION_CLAIMS"
    elif set(frozen_claim_pins)!=ids:
        status="HOLD_RUST252_MISSING_OUTSIDE_CLAIM_PINS"
    elif any(frozen_claim_pins[r["source_custodian_id"]]!=r["claim_sha256"]
             for r in claims):
        status="HOLD_RUST252_COORDINATED_REPIN_DETECTED"
    else:
        status="HOLD_RUST252_INDEPENDENT_CONTROL_UNPROVEN"
    return {"status":status,"upstream_status":upstream["status"],
            "observed_claims":claims,"shared_claims":conflicts,
            "distinct_controllers_claimed":len(controllers),
            "independent_custody_verified":False,"independent_control_verified":False,
            "restoration_finality_authorized":False,"recovery_authorized":False,
            "successor_authorized":False,"active_successors":[]}
