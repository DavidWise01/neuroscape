#!/usr/bin/env python3
"""RUST-234: signed externally pinned custody challenge issuance.

Issuer signatures verify cryptographic assertions, not independent beneficial
custody. All retained pins must be frozen outside the candidate controller.
Observation only; never enable recovery or successor activation.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_quorum_provenance_rust233 import qualify as qualify_233

FIELDS={"schema","issuer_id","custodian_id","original_provenance_sha256",
        "session_highwater_sha256","original_checkpoint_sha256",
        "prior_issuance_sha256","challenge_sha256","issuance_epoch"}
SIGNED={"statement","public_key_pem","signature_b64"}

def issuance(issuer_id,custodian_id,original_provenance_sha256,
             session_highwater_sha256,original_checkpoint_sha256,
             prior_issuance_sha256,challenge_sha256,issuance_epoch):
    if any(not isinstance(x,str) or not x for x in (issuer_id,custodian_id)):
        raise ValueError("RUST234_INVALID_IDENTITY")
    if type(issuance_epoch) is not int or issuance_epoch<1:
        raise ValueError("RUST234_INVALID_EPOCH")
    for name,value in (("PROVENANCE",original_provenance_sha256),
                       ("SESSION",session_highwater_sha256),
                       ("ORIGIN",original_checkpoint_sha256),
                       ("PARENT",prior_issuance_sha256),
                       ("CHALLENGE",challenge_sha256)):
        _hash(value,"RUST234_"+name)
    return {"schema":"rust234-custody-challenge-issuance-v1",
            "issuer_id":issuer_id,"custodian_id":custodian_id,
            "original_provenance_sha256":original_provenance_sha256,
            "session_highwater_sha256":session_highwater_sha256,
            "original_checkpoint_sha256":original_checkpoint_sha256,
            "prior_issuance_sha256":prior_issuance_sha256,
            "challenge_sha256":challenge_sha256,"issuance_epoch":issuance_epoch}

def qualify(rust233_args,signed_issuances,issuer_key_roots,
            frozen_issuance_pins,prior_issuance_pin,
            consumed_challenges=(),required=3):
    upstream=qualify_233(**rust233_args)
    _hash(prior_issuance_pin,"RUST234_PRIOR_ISSUANCE")
    if (not isinstance(signed_issuances,list) or
        not isinstance(issuer_key_roots,dict) or
        not isinstance(frozen_issuance_pins,dict) or
        not isinstance(consumed_challenges,(tuple,list,set)) or
        type(required) is not int or required<3):
        raise ValueError("RUST234_INVALID_QUALIFICATION_INPUT")
    used=set(consumed_challenges)
    for challenge in used:_hash(challenge,"RUST234_CONSUMED_CHALLENGE")
    original={x["custodian_id"]:x["receipt_sha256"]
              for x in upstream["provenance_receipts"]}
    session_head=rust233_args["rust232_args"]["rust231_args"]["external_highwater_pin"]
    origin=(rust233_args["rust232_args"]["rust231_args"]["rust230_args"]
            ["rust229_args"]["rust228_args"]["fixed_external_head"])
    ids=set();keys=set();custodians=set();records=[]
    for signed in signed_issuances:
        if not isinstance(signed,dict) or set(signed)!=SIGNED:
            raise ValueError("RUST234_INVALID_SIGNED_ISSUANCE")
        doc=signed["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST234_INVALID_ISSUANCE")
        rebuilt=issuance(**{k:doc[k] for k in (
            "issuer_id","custodian_id","original_provenance_sha256",
            "session_highwater_sha256","original_checkpoint_sha256",
            "prior_issuance_sha256","challenge_sha256","issuance_epoch")})
        if doc!=rebuilt:
            raise ValueError("RUST234_NONCANONICAL_ISSUANCE")
        wid=doc["issuer_id"];cid=doc["custodian_id"]
        if wid in ids or wid not in issuer_key_roots:
            raise ValueError("RUST234_DUPLICATE_OR_UNKNOWN_ISSUER")
        ids.add(wid)
        key=issuer_key_roots[wid]
        _hash(key,"RUST234_ISSUER_SIGNING_ROOT")
        if key in keys:
            raise ValueError("RUST234_REUSED_ISSUER_KEY")
        keys.add(key)
        if cid in custodians:
            raise ValueError("RUST234_DUPLICATE_CUSTODY_TARGET")
        custodians.add(cid)
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST234_REPLAYED_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(signed["public_key_pem"],str):
            raise ValueError("RUST234_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),signed["signature_b64"],
                signed["public_key_pem"].encode("ascii"),key)
        records.append({"issuer_id":wid,"custodian_id":cid,
                        "issuance_sha256":digest(doc),
                        "original_provenance_sha256":doc["original_provenance_sha256"],
                        "session_highwater_sha256":doc["session_highwater_sha256"],
                        "original_checkpoint_sha256":doc["original_checkpoint_sha256"],
                        "prior_issuance_sha256":doc["prior_issuance_sha256"],
                        "issuance_epoch":doc["issuance_epoch"]})
    for pin in frozen_issuance_pins.values():
        _hash(pin,"RUST234_FROZEN_OUTSIDE_ISSUANCE_PIN")
    if upstream["status"]!="HOLD_RUST233_INDEPENDENCE_NOT_EXTERNALLY_PROVEN":
        status="HOLD_RUST234_PREDECESSOR_CONFLICT"
    elif len(records)<required:
        status="HOLD_RUST234_INSUFFICIENT_ISSUERS"
    elif any(r["original_provenance_sha256"]!=original.get(r["custodian_id"]) or
             r["session_highwater_sha256"]!=session_head or
             r["original_checkpoint_sha256"]!=origin for r in records):
        status="HOLD_RUST234_ORIGINAL_CUSTODY_CONFLICT"
    elif any(r["prior_issuance_sha256"]!=prior_issuance_pin or
             r["issuance_epoch"]!=1 for r in records):
        status="HOLD_RUST234_ISSUANCE_ANCESTRY_CONFLICT"
    elif set(frozen_issuance_pins)!=ids:
        status="HOLD_RUST234_MISSING_OUTSIDE_ISSUANCE_PINS"
    elif any(frozen_issuance_pins[r["issuer_id"]]!=r["issuance_sha256"]
             for r in records):
        status="HOLD_RUST234_COORDINATED_ISSUANCE_REPIN"
    else:
        status="HOLD_RUST234_INDEPENDENT_ISSUER_CONTROL_UNPROVEN"
    return {"status":status,"rust233_status":upstream["status"],
            "signed_issuance_receipts":records,
            "consumed_challenge_highwater":sorted(used),
            "independent_custody_verified":False,
            "recovery_authorized":False,"replacement_authorized":False,
            "active_successors":[]}
