#!/usr/bin/env python3
"""RUST-233: independently pinned custody provenance and coordinated repin challenge.

Observation only. A trusted external pin must be fixed before the proposed
mutation. A controller able to alter *all* historical custody records and their
allegedly external references cannot be detected by local verification alone.
"""
from reconcile_external_trace_rust175 import canonical
from publication_sessions_rust205 import digest
from key_rotation_rust182 import _hash, _verify
from inheritance_rejoin_quorum_rust232 import qualify as qualify_232

FIELDS={"schema","custodian_id","controller_id","session_highwater_sha256",
        "original_checkpoint_sha256","original_vote_sha256",
        "challenge_sha256","custody_epoch"}
SIGNED={"statement","public_key_pem","signature_b64"}

def provenance(custodian_id,controller_id,session_highwater_sha256,
               original_checkpoint_sha256,original_vote_sha256,
               challenge_sha256,custody_epoch):
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST233_INVALID_CUSTODIAN")
    if not isinstance(controller_id,str) or not controller_id:
        raise ValueError("RUST233_INVALID_CONTROLLER")
    if type(custody_epoch) is not int or custody_epoch<1:
        raise ValueError("RUST233_INVALID_EPOCH")
    for name,value in (("HIGHWATER",session_highwater_sha256),
                       ("ORIGIN",original_checkpoint_sha256),
                       ("VOTE",original_vote_sha256),
                       ("CHALLENGE",challenge_sha256)):
        _hash(value,"RUST233_"+name)
    return {"schema":"rust233-custody-provenance-v1","custodian_id":custodian_id,
            "controller_id":controller_id,
            "session_highwater_sha256":session_highwater_sha256,
            "original_checkpoint_sha256":original_checkpoint_sha256,
            "original_vote_sha256":original_vote_sha256,
            "challenge_sha256":challenge_sha256,
            "custody_epoch":custody_epoch}

def qualify(rust232_args,signed_provenance,frozen_custody_pins,
            original_key_pins,consumed_challenges=(),required=3):
    upstream=qualify_232(**rust232_args)
    if (not isinstance(signed_provenance,list) or
        not isinstance(frozen_custody_pins,dict) or
        not isinstance(original_key_pins,dict) or
        not isinstance(consumed_challenges,(list,tuple,set)) or
        type(required) is not int or required<3):
        raise ValueError("RUST233_INVALID_QUALIFICATION")
    prior_votes={v["custodian_id"]:v["vote_sha256"]
                 for v in upstream["verified_votes"]}
    session_head=rust232_args["rust231_args"]["external_highwater_pin"]
    origin=(rust232_args["rust231_args"]["rust230_args"]["rust229_args"]
            ["rust228_args"]["fixed_external_head"])
    used=set(consumed_challenges)
    for challenge in used:_hash(challenge,"RUST233_CONSUMED_CHALLENGE")
    ids=set();signers=set();records=[];controllers={}
    for item in signed_provenance:
        if not isinstance(item,dict) or set(item)!=SIGNED:
            raise ValueError("RUST233_INVALID_SIGNED_PROVENANCE")
        doc=item["statement"]
        if not isinstance(doc,dict) or set(doc)!=FIELDS:
            raise ValueError("RUST233_INVALID_PROVENANCE")
        expected=provenance(**{k:doc[k] for k in (
            "custodian_id","controller_id","session_highwater_sha256",
            "original_checkpoint_sha256","original_vote_sha256",
            "challenge_sha256","custody_epoch")})
        if doc!=expected:
            raise ValueError("RUST233_NONCANONICAL_PROVENANCE")
        wid=doc["custodian_id"]
        if wid in ids or wid not in original_key_pins:
            raise ValueError("RUST233_UNKNOWN_OR_DUPLICATE_CUSTODIAN")
        ids.add(wid)
        signing_root=original_key_pins[wid]
        _hash(signing_root,"RUST233_ORIGINAL_SIGNING_ROOT")
        if signing_root in signers:
            raise ValueError("RUST233_SHARED_SIGNING_KEY")
        signers.add(signing_root)
        if doc["challenge_sha256"] in used:
            raise ValueError("RUST233_REPLAYED_CHALLENGE")
        used.add(doc["challenge_sha256"])
        if not isinstance(item["public_key_pem"],str):
            raise ValueError("RUST233_INVALID_PUBLIC_KEY")
        _verify(canonical(doc),item["signature_b64"],
                item["public_key_pem"].encode("ascii"),signing_root)
        receipt_sha=digest(doc)
        controllers.setdefault(doc["controller_id"],[]).append(wid)
        records.append({"custodian_id":wid,"controller_id":doc["controller_id"],
                        "receipt_sha256":receipt_sha,
                        "session_highwater_sha256":doc["session_highwater_sha256"],
                        "original_checkpoint_sha256":doc["original_checkpoint_sha256"],
                        "original_vote_sha256":doc["original_vote_sha256"],
                        "custody_epoch":doc["custody_epoch"]})
    for pin in frozen_custody_pins.values():_hash(pin,"RUST233_OUTSIDE_CUSTODY_RECEIPT")
    if upstream["status"]!="HOLD_RUST232_INDEPENDENT_QUORUM_UNPROVEN":
        status="HOLD_RUST233_PREDECESSOR_NOT_QUALIFIED"
    elif len(records)<required:
        status="HOLD_RUST233_INSUFFICIENT_WITNESSES"
    elif any(r["session_highwater_sha256"]!=session_head or
             r["original_checkpoint_sha256"]!=origin or
             r["original_vote_sha256"]!=prior_votes.get(r["custodian_id"])
             for r in records):
        status="HOLD_RUST233_ORIGINAL_ANCESTRY_CONFLICT"
    elif any(r["custody_epoch"]!=1 for r in records):
        status="HOLD_RUST233_EPOCH_CONFLICT"
    elif set(frozen_custody_pins)!=ids:
        status="HOLD_RUST233_MISSING_OUTSIDE_RECEIPTS"
    elif any(frozen_custody_pins[r["custodian_id"]]!=r["receipt_sha256"] for r in records):
        status="HOLD_RUST233_COORDINATED_REPIN_DETECTED"
    elif any(len(members)>1 for members in controllers.values()):
        status="HOLD_RUST233_SHARED_CONTROLLER"
    else:
        status="HOLD_RUST233_INDEPENDENCE_NOT_EXTERNALLY_PROVEN"
    return {"status":status,"rust232_status":upstream["status"],
            "provenance_receipts":records,
            "declared_controller_groups":[{"controller_id":k,"custodians":sorted(v)}
                                          for k,v in sorted(controllers.items())],
            "immutable_outside_reference_assumed":True,
            "independent_custody_verified":False,
            "active_successors":[],"replacement_authorized":False,
            "recovery_authorized":False}
