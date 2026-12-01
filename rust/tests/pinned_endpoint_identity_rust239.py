#!/usr/bin/env python3
"""RUST-239 — frozen endpoint identity and witnessed transport qualification.

This is a deliberately OFFLINE/transport-injected verifier. It refuses a live
network request without externally observable TLS-peer evidence. DNS preflight
alone cannot establish the IP actually used by a connection. Independent
custody and network-path control are NEVER concluded from local fixtures.
"""
import ipaddress
import json
import re
from datetime import datetime,timezone
from urllib.parse import urlsplit
from external_receipt_acquisition_rust238 import acquire,sha,MAX_BYTES

FIELDS={"schema","custodian_id","endpoint_url","witness_key_pin",
        "allowed_peer_ip","identity_epoch","valid_until","prior_identity_sha256"}

def _hash(v):
    if not isinstance(v,str) or not re.fullmatch("[0-9a-f]{64}",v):
        raise ValueError("RUST239_INVALID_DIGEST")

def _host(url):
    if not isinstance(url,str):
        raise ValueError("RUST239_INVALID_ENDPOINT")
    try:
        parsed=urlsplit(url)
        port=parsed.port
    except ValueError:
        raise ValueError("RUST239_INVALID_ENDPOINT") from None
    host=parsed.hostname
    if (parsed.scheme!="https" or not host or parsed.username is not None or
        parsed.password is not None or port not in (None,443) or
        parsed.fragment or parsed.query or not parsed.path.startswith("/") or
        len(url)>1024):
        raise ValueError("RUST239_INVALID_ENDPOINT")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?",host):
        raise ValueError("RUST239_INVALID_ENDPOINT")
    if host in ("localhost",) or host.endswith((".localhost",".local",".internal")):
        raise ValueError("RUST239_LOCAL_ENDPOINT")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("RUST239_IP_LITERAL_ENDPOINT")
    if "." not in host or ".." in host or any(not part or len(part)>63 for part in host.split(".")):
        raise ValueError("RUST239_INVALID_ENDPOINT")
    return host

def _public_ip(value):
    try:
        address=ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("RUST239_INVALID_PEER_IP") from None
    if not address.is_global:
        raise ValueError("RUST239_NONPUBLIC_PEER")
    return str(address)

def identity(custodian_id,endpoint_url,witness_key_pin,allowed_peer_ip,
             identity_epoch,valid_until,prior_identity_sha256):
    if not isinstance(custodian_id,str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",custodian_id):
        raise ValueError("RUST239_INVALID_CUSTODIAN")
    _host(endpoint_url);_hash(witness_key_pin);_hash(prior_identity_sha256)
    peer=_public_ip(allowed_peer_ip)
    if type(identity_epoch) is not int or identity_epoch<1:
        raise ValueError("RUST239_INVALID_EPOCH")
    if not isinstance(valid_until,str):
        raise ValueError("RUST239_INVALID_EXPIRY")
    try:
        expiration=datetime.fromisoformat(valid_until.replace("Z","+00:00"))
    except ValueError:
        raise ValueError("RUST239_INVALID_EXPIRY") from None
    if expiration.tzinfo is None:
        raise ValueError("RUST239_INVALID_EXPIRY")
    return {"schema":"rust239-pinned-endpoint-identity-v1",
            "custodian_id":custodian_id,"endpoint_url":endpoint_url,
            "witness_key_pin":witness_key_pin,"allowed_peer_ip":peer,
            "identity_epoch":identity_epoch,"valid_until":valid_until,
            "prior_identity_sha256":prior_identity_sha256}

def canonical(doc):
    return json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()

def qualify_and_acquire(manifest,frozen_identity_sha256,frozen_receipt_sha256,
                        archive,transport=None,now=None,consumed_receipts=()):
    """Transport must yield bytes and independently observed peer/TLS evidence.

    transport(url, max_bytes) -> dict:
      bytes, peer_ip, tls_host, tls_verified, redirect_count
    No default transport: using urllib without binding the verified peer to the
    real TLS socket would create a DNS rebinding/TOCTOU bypass.
    """
    _hash(frozen_identity_sha256);_hash(frozen_receipt_sha256)
    if not isinstance(manifest,dict) or set(manifest)!=FIELDS:
        raise ValueError("RUST239_INVALID_IDENTITY_MANIFEST")
    canonical_manifest=identity(**{k:manifest[k] for k in (
        "custodian_id","endpoint_url","witness_key_pin","allowed_peer_ip",
        "identity_epoch","valid_until","prior_identity_sha256")})
    if manifest!=canonical_manifest:
        raise ValueError("RUST239_NONCANONICAL_IDENTITY")
    if sha(canonical(manifest))!=frozen_identity_sha256:
        return _hold("HOLD_RUST239_FROZEN_IDENTITY_CONFLICT")
    current=now if now is not None else datetime.now(timezone.utc)
    if not isinstance(current,datetime) or current.tzinfo is None:
        raise ValueError("RUST239_INVALID_CURRENT_TIME")
    expiration=datetime.fromisoformat(manifest["valid_until"].replace("Z","+00:00"))
    if current>=expiration:
        return _hold("HOLD_RUST239_EXPIRED_IDENTITY")
    if not isinstance(consumed_receipts,(tuple,list,set)):
        raise ValueError("RUST239_INVALID_REPLAY_REGISTER")
    if frozen_receipt_sha256 in consumed_receipts:
        return _hold("HOLD_RUST239_REPLAYED_RECEIPT")
    if transport is None:
        return _hold("HOLD_RUST239_NO_PEER_BOUND_TRANSPORT")
    observed=transport(manifest["endpoint_url"],MAX_BYTES)
    if not isinstance(observed,dict) or set(observed)!={
        "bytes","peer_ip","tls_host","tls_verified","redirect_count"}:
        raise ValueError("RUST239_INVALID_TRANSPORT_EVIDENCE")
    peer=_public_ip(observed["peer_ip"])
    if (peer!=manifest["allowed_peer_ip"] or
        observed["tls_host"]!=_host(manifest["endpoint_url"]) or
        observed["tls_verified"] is not True or
        type(observed["redirect_count"]) is not int or
        observed["redirect_count"]!=0):
        return _hold("HOLD_RUST239_PEER_OR_TLS_BINDING_CONFLICT")
    raw=observed["bytes"]
    if not isinstance(raw,bytes) or len(raw)>MAX_BYTES:
        raise ValueError("RUST239_INVALID_RECEIPT_BYTES")
    if sha(raw)!=frozen_receipt_sha256:
        return _hold("HOLD_RUST239_RECEIPT_REPIN_DETECTED")
    acquired=acquire(manifest["endpoint_url"],frozen_receipt_sha256,archive,
                     fetcher=lambda url,max_bytes:raw)
    path=acquired["path"]
    return {"status":"HOLD_RUST239_INDEPENDENT_ORIGIN_CUSTODY_UNPROVEN",
            "receipt_archive_path":path,
            "receipt_sha256":frozen_receipt_sha256,
            "identity_sha256":frozen_identity_sha256,
            "peer_binding_reported":True,
            "independent_custody_verified":False,
            "recovery_authorized":False,"active_successors":[]}

def _hold(reason):
    return {"status":reason,"independent_custody_verified":False,
            "recovery_authorized":False,"active_successors":[]}
