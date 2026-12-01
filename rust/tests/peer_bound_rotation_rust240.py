#!/usr/bin/env python3
"""RUST-240 — socket-bound HTTPS fetch and dual-signed custody-key rotation.

TCP connects directly to the frozen public IP; TLS SNI and hostname
verification use the frozen DNS name. No DNS preflight or redirect following.
Local cryptographic qualifications do NOT establish outside-custodian control.
"""
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import urlsplit
from pinned_endpoint_identity_rust239 import _host,_public_ip,identity,canonical
from external_receipt_acquisition_rust238 import sha,MAX_BYTES
from key_rotation_rust182 import _verify

ROTATION_FIELDS={"schema","custodian_id","previous_identity_sha256",
                 "next_identity_sha256","previous_key_sha256",
                 "next_key_sha256","challenge_sha256","epoch_before","epoch_after"}
SIGNATURE_FIELDS={"public_key_pem","signature_b64"}

def fetch_pinned(manifest,limit=MAX_BYTES,timeout=8):
    """Retrieve bytes through a real certificate-verified socket to pinned IP.

    No proxies, cookies, redirects, DNS lookup, fallback IP, or supplied TLS
    verification assertions. Caller must separately pin the response digest.
    """
    if not isinstance(manifest,dict) or manifest!=identity(**{k:manifest[k] for k in (
            "custodian_id","endpoint_url","witness_key_pin","allowed_peer_ip",
            "identity_epoch","valid_until","prior_identity_sha256")}):
        raise ValueError("RUST240_INVALID_ENDPOINT_MANIFEST")
    if type(limit) is not int or not (1<=limit<=MAX_BYTES):
        raise ValueError("RUST240_INVALID_BYTE_LIMIT")
    if type(timeout) not in (int,float) or not (0<timeout<=15):
        raise ValueError("RUST240_INVALID_TIMEOUT")
    parsed=urlsplit(manifest["endpoint_url"])
    host=_host(manifest["endpoint_url"])
    target=_public_ip(manifest["allowed_peer_ip"])
    request_path=parsed.path or "/"
    with socket.create_connection((target,443),timeout=timeout) as sock:
        with ssl.create_default_context().wrap_socket(sock,server_hostname=host) as tls:
            peer=_public_ip(tls.getpeername()[0])
            if peer!=target:
                raise ValueError("RUST240_SOCKET_PEER_SUBSTITUTION")
            # The default context verifies both chain and the expected SNI host.
            tls.sendall(("GET "+request_path+" HTTP/1.1\r\nHost: "+host+
                         "\r\nAccept: application/json\r\nConnection: close\r\n\r\n").encode("ascii"))
            response=http.client.HTTPResponse(tls)
            response.begin()
            if response.status!=200:
                raise ValueError("RUST240_HTTP_STATUS_OR_REDIRECT_REJECTED")
            if response.getheader("Content-Encoding") not in (None,"identity"):
                raise ValueError("RUST240_CONTENT_ENCODING_REJECTED")
            body=response.read(limit+1)
            if len(body)>limit:
                raise ValueError("RUST240_RECEIPT_TOO_LARGE")
            return {"bytes":body,"peer_ip":peer,"tls_host":host,
                    "tls_verified":True,"redirect_count":0}

def rotation_statement(custodian_id,previous_identity_sha256,next_identity_sha256,
                       previous_key_sha256,next_key_sha256,challenge_sha256,epoch_before):
    from pinned_endpoint_identity_rust239 import _hash
    if not isinstance(custodian_id,str) or not custodian_id:
        raise ValueError("RUST240_INVALID_CUSTODIAN")
    for v in (previous_identity_sha256,next_identity_sha256,
              previous_key_sha256,next_key_sha256,challenge_sha256):_hash(v)
    if previous_key_sha256==next_key_sha256:
        raise ValueError("RUST240_UNCHANGED_KEY")
    if type(epoch_before) is not int or epoch_before<1:
        raise ValueError("RUST240_INVALID_EPOCH")
    return {"schema":"rust240-dual-signed-custodian-rotation-v1",
            "custodian_id":custodian_id,
            "previous_identity_sha256":previous_identity_sha256,
            "next_identity_sha256":next_identity_sha256,
            "previous_key_sha256":previous_key_sha256,
            "next_key_sha256":next_key_sha256,
            "challenge_sha256":challenge_sha256,
            "epoch_before":epoch_before,"epoch_after":epoch_before+1}

def qualify_rotation(previous_manifest,next_manifest,document,
                     retiring_signature,replacement_signature,
                     frozen_previous_identity_sha256,
                     frozen_retiring_key_sha256,consumed_challenges=()):
    """Check original pin and both signatures; never authorize rotation usage."""
    if not isinstance(previous_manifest,dict) or not isinstance(next_manifest,dict):
        raise ValueError("RUST240_INVALID_MANIFEST")
    old=identity(**{k:previous_manifest[k] for k in (
        "custodian_id","endpoint_url","witness_key_pin","allowed_peer_ip",
        "identity_epoch","valid_until","prior_identity_sha256")})
    new=identity(**{k:next_manifest[k] for k in (
        "custodian_id","endpoint_url","witness_key_pin","allowed_peer_ip",
        "identity_epoch","valid_until","prior_identity_sha256")})
    if old!=previous_manifest or new!=next_manifest:
        raise ValueError("RUST240_NONCANONICAL_MANIFEST")
    previous_pin=sha(canonical(old));next_pin=sha(canonical(new))
    if previous_pin!=frozen_previous_identity_sha256 or old["witness_key_pin"]!=frozen_retiring_key_sha256:
        return _hold("HOLD_RUST240_FROZEN_PREDECESSOR_CONFLICT")
    if (old["custodian_id"]!=new["custodian_id"] or
        new["prior_identity_sha256"]!=previous_pin or
        new["identity_epoch"]!=old["identity_epoch"]+1):
        return _hold("HOLD_RUST240_ROTATION_ANCESTRY_CONFLICT")
    if not isinstance(document,dict) or set(document)!=ROTATION_FIELDS:
        raise ValueError("RUST240_INVALID_ROTATION_DOCUMENT")
    expected=rotation_statement(old["custodian_id"],previous_pin,next_pin,
            old["witness_key_pin"],new["witness_key_pin"],
            document["challenge_sha256"],old["identity_epoch"])
    if document!=expected:
        return _hold("HOLD_RUST240_ROTATION_STATEMENT_CONFLICT")
    if not isinstance(consumed_challenges,(list,tuple,set)):
        raise ValueError("RUST240_INVALID_CHALLENGE_REGISTER")
    if document["challenge_sha256"] in consumed_challenges:
        return _hold("HOLD_RUST240_ROTATION_REPLAY")
    for sig,key_pin in ((retiring_signature,old["witness_key_pin"]),
                        (replacement_signature,new["witness_key_pin"])):
        if not isinstance(sig,dict) or set(sig)!=SIGNATURE_FIELDS:
            raise ValueError("RUST240_INVALID_ROTATION_SIGNATURE")
        if not isinstance(sig["public_key_pem"],str):
            raise ValueError("RUST240_INVALID_PUBLIC_KEY")
        _verify(canonical(document),sig["signature_b64"],
                sig["public_key_pem"].encode("ascii"),key_pin)
    return _hold("HOLD_RUST240_EXTERNAL_ROTATION_CUSTODY_UNPROVEN")

def _hold(status):
    return {"status":status,"independent_custody_verified":False,
            "rotation_authorized":False,"recovery_authorized":False,
            "active_successors":[]}
