#!/usr/bin/env python3
"""RUST-225: dual-signed inheritance-witness succession, observational HOLD.

Frozen RUST-223 sessions are audited before every claim. Both the original
witness and a separately pinned proposed successor sign identical canonical
Ed25519 statements tied to the historical acquisition head, the inheritance
statement commitment, an ancestor, an epoch and a one-use challenge.
Disputed signed candidates are retained. No registry update, key promotion,
independent beneficial custody claim, or recovery authorization is possible.
"""
from reconcile_external_trace_rust175 import canonical
from key_rotation_rust182 import _hash,_verify
from publication_sessions_rust205 import digest
from inheritance_sessions_rust223 import audit_sessions

DOC_KEYS={"schema","predecessor_id","successor_id","acquisition_head_sha256",
          "inheritance_statement_sha256","predecessor_key_sha256",
          "successor_key_sha256","prior_succession_sha256",
          "challenge_sha256","epoch"}
CLAIM_KEYS={"statement","predecessor_public_pem","predecessor_signature_b64",
            "successor_public_pem","successor_signature_b64"}

def succession_statement(predecessor_id,successor_id,acquisition_head_sha256,
                         inheritance_statement_sha256,predecessor_key_sha256,
                         successor_key_sha256,prior_succession_sha256,
                         challenge_sha256,epoch):
    if (not isinstance(predecessor_id,str) or not predecessor_id.strip() or
        not isinstance(successor_id,str) or not successor_id.strip()
        or predecessor_id==successor_id):
        raise ValueError("INVALID_INHERITANCE_SUCCESSION_IDENTITIES")
    if type(epoch) is not int or epoch<1:
        raise ValueError("INVALID_INHERITANCE_SUCCESSION_EPOCH")
    for label,value in (("ACQUISITION",acquisition_head_sha256),
              ("INHERITANCE",inheritance_statement_sha256),
              ("PREDECESSOR",predecessor_key_sha256),
              ("SUCCESSOR",successor_key_sha256),
              ("PARENT",prior_succession_sha256),("CHALLENGE",challenge_sha256)):
        _hash(value,label)
    if predecessor_key_sha256==successor_key_sha256:
        raise ValueError("SHARED_INHERITANCE_SUCCESSION_SIGNING_KEY")
    return {"schema":"rust225-inheritance-witness-succession-v1",
            "predecessor_id":predecessor_id,"successor_id":successor_id,
            "acquisition_head_sha256":acquisition_head_sha256,
            "inheritance_statement_sha256":inheritance_statement_sha256,
            "predecessor_key_sha256":predecessor_key_sha256,
            "successor_key_sha256":successor_key_sha256,
            "prior_succession_sha256":prior_succession_sha256,
            "challenge_sha256":challenge_sha256,"epoch":epoch}

def qualify_succession(acquisition_sessions,fixed_acquisition_head,
                       inheritance_statement_pin,claims,successor_key_pins,
                       prior_succession_pin,used_challenges=(),expected_epoch=1,
                       required=3):
    audit=audit_sessions(acquisition_sessions,fixed_acquisition_head,required)
    _hash(inheritance_statement_pin,"INHERITANCE_STATEMENT_PIN")
    _hash(prior_succession_pin,"PRIOR_INHERITANCE_SUCCESSION_PIN")
    if acquisition_sessions[0]["statement_pin"]!=inheritance_statement_pin:
        raise ValueError("INHERITANCE_SUCCESSION_STATEMENT_REPIN")
    if (not isinstance(claims,list) or not claims or
        not isinstance(successor_key_pins,dict)):
        raise ValueError("INVALID_INHERITANCE_SUCCESSION_CLAIMS")
    if type(expected_epoch) is not int or expected_epoch<1:
        raise ValueError("INVALID_EXPECTED_INHERITANCE_EPOCH")
    if not isinstance(used_challenges,(tuple,list,set)):
        raise ValueError("INVALID_CONSUMED_INHERITANCE_CHALLENGES")
    for item in used_challenges:_hash(item,"CONSUMED_INHERITANCE_CHALLENGE")
    historical_keys=acquisition_sessions[0]["key_pins"]
    branches={};pairs=set();successor_keys=set();challenges=set()
    for claim in claims:
        if not isinstance(claim,dict) or set(claim)!=CLAIM_KEYS:
            raise ValueError("INVALID_INHERITANCE_SUCCESSION_CLAIM")
        doc=claim["statement"]
        if not isinstance(doc,dict) or set(doc)!=DOC_KEYS:
            raise ValueError("INVALID_INHERITANCE_SUCCESSION_STATEMENT")
        reconstructed=succession_statement(**{k:doc[k] for k in (
             "predecessor_id","successor_id","acquisition_head_sha256",
             "inheritance_statement_sha256","predecessor_key_sha256",
             "successor_key_sha256","prior_succession_sha256",
             "challenge_sha256","epoch")})
        if doc!=reconstructed:
            raise ValueError("NONCANONICAL_INHERITANCE_SUCCESSION_STATEMENT")
        predecessor=doc["predecessor_id"];successor=doc["successor_id"]
        if predecessor not in historical_keys or successor in historical_keys:
            raise ValueError("UNREGISTERED_OR_ALREADY_ACTIVE_INHERITANCE_WITNESS")
        if successor not in successor_key_pins:
            raise ValueError("UNPINNED_INHERITANCE_SUCCESSOR")
        if (predecessor,successor) in pairs:
            raise ValueError("DUPLICATE_INHERITANCE_SUCCESSION_PAIR")
        pairs.add((predecessor,successor))
        if (doc["acquisition_head_sha256"]!=fixed_acquisition_head or
            doc["inheritance_statement_sha256"]!=inheritance_statement_pin):
            raise ValueError("INHERITANCE_SUCCESSION_ANCESTRY_CONFLICT")
        if (doc["prior_succession_sha256"]!=prior_succession_pin or
            doc["epoch"]!=expected_epoch):
            raise ValueError("INHERITANCE_SUCCESSION_STALE_PARENT_OR_EPOCH")
        if doc["predecessor_key_sha256"]!=historical_keys[predecessor]:
            raise ValueError("INHERITANCE_SUCCESSION_PREDECESSOR_KEY_REPIN")
        if doc["successor_key_sha256"]!=successor_key_pins[successor]:
            raise ValueError("INHERITANCE_SUCCESSION_SUCCESSOR_KEY_REPIN")
        if doc["successor_key_sha256"] in successor_keys:
            raise ValueError("INHERITANCE_SUCCESSION_REUSED_SUCCESSOR_KEY")
        successor_keys.add(doc["successor_key_sha256"])
        challenge=doc["challenge_sha256"]
        if challenge in challenges or challenge in used_challenges:
            raise ValueError("REPLAYED_INHERITANCE_SUCCESSION_CHALLENGE")
        challenges.add(challenge)
        if (not isinstance(claim["predecessor_public_pem"],str) or
            not isinstance(claim["successor_public_pem"],str)):
            raise ValueError("INVALID_INHERITANCE_SUCCESSION_PUBLIC_KEY")
        message=canonical(doc)
        _verify(message,claim["predecessor_signature_b64"],
                claim["predecessor_public_pem"].encode("ascii"),historical_keys[predecessor])
        _verify(message,claim["successor_signature_b64"],
                claim["successor_public_pem"].encode("ascii"),successor_key_pins[successor])
        branches.setdefault(predecessor,[]).append({
            "successor_id":successor,"statement_sha256":digest(doc),
            "challenge_sha256":challenge})
    contested={k:sorted(v,key=lambda x:x["successor_id"]) for k,v in branches.items()
               if len(v)>1}
    return {"status":"HOLD_CONTESTED_INHERITANCE_WITNESS_SUCCESSION" if contested
                     else "HOLD_DUAL_SIGNED_INHERITANCE_WITNESS_SUCCESSION",
            "candidates":sum(len(v) for v in branches.values()),
            "contested_predecessors":contested,
            "historical_acquisition_head_sha256":audit["session_head_sha256"],
            "dual_signatures_verified":True,
            "independent_custody_verified":False,"active_successors":[],
            "replacement_authorized":False,"recovery_authorized":False}
