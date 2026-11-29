"""RUST-137 deterministic acquisition-probe qualification, no network calls."""
import base64
import hashlib
import unittest
from external_acquisition_probe_rust137 import (
    ALLOWED,MAX_BYTES,DOMAIN,HOLD,acquire,audit,missing,validate_target,
    validate_request,object_hash)

def h(text):return hashlib.sha256(text.encode()).hexdigest()
def requests():
    return [{"url":"https://raw.githubusercontent.com/DavidWise01/neuroscape/main/README.md",
             "witness_id":"witness-"+str(i),
             "challenge_nonce_sha256":h("challenge-"+str(i)),
             "expected_sha256":None,
             "declared_source_root":"GITHUB_PUBLIC_CORPUS"}
             for i in range(3)]
def transport(url):
    return 200,{"Content-Type":"text/plain","ETag":"\"example\""},b"read-only acquired bytes"
def distinct_transport(url):
    return 200,{"Content-Type":"text/plain"},url.encode()
def bad_transport(url):
    return 404,{"Content-Type":"text/html"},b"not found"

class ExternalAcquisitionProbeRUST137(unittest.TestCase):
    def test_missing_evidence_is_hold(self):
        self.assertEqual(missing()["status"],"HOLD_MISSING_EXTERNAL_ACQUISITION_BYTES")
    def test_three_bounded_fetches(self):
        result=audit(requests(),distinct_transport)
        self.assertEqual(result["bounded_public_retrievals_observed"],3)
    def test_three_fetches_are_not_three_witnesses(self):
        result=audit(requests(),distinct_transport)
        self.assertEqual(result["independently_authenticated_witnesses"],0)
        self.assertFalse(result["external_channel_independence_verified"])
    def test_success_preserves_byte_base64(self):
        receipt=acquire(requests()[0],transport)
        self.assertEqual(base64.b64decode(receipt["payload_base64"]),
                         b"read-only acquired bytes")
    def test_success_preserves_sha256(self):
        receipt=acquire(requests()[0],transport)
        self.assertEqual(receipt["payload_sha256"],h("read-only acquired bytes"))
    def test_success_preserves_status(self):
        self.assertEqual(acquire(requests()[0],transport)["response_status"],200)
    def test_success_preserves_response_headers(self):
        r=acquire(requests()[0],transport)
        self.assertEqual(r["content_type"],"text/plain")
        self.assertEqual(r["etag"],"\"example\"")
    def test_receipt_digest_deterministic(self):
        a=acquire(requests()[0],transport)
        self.assertEqual(a["receipt_sha256"],object_hash({
            k:v for k,v in a.items() if k!="receipt_sha256"}))
    def test_deterministic_audit(self):
        self.assertEqual(audit(requests(),transport),audit(requests(),transport))
    def test_common_source_ancestry_always_retained(self):
        self.assertIn("COMMON_GITHUB_SOURCE_ANCESTRY",
                      audit(requests(),distinct_transport)["retained_conflicts"])
    def test_identical_bytes_detected(self):
        self.assertIn("DUPLICATED_RETRIEVED_BYTES",
                      audit(requests(),transport)["retained_conflicts"])
    def test_duplicate_challenge_detected(self):
        q=requests();q[1]["challenge_nonce_sha256"]=q[0]["challenge_nonce_sha256"]
        self.assertIn("REPLAYED_CHALLENGE_NONCE",
                      audit(q,distinct_transport)["retained_conflicts"])
    def test_duplicate_witness_detected(self):
        q=requests();q[1]["witness_id"]=q[0]["witness_id"]
        self.assertIn("REUSED_WITNESS_ID",
                      audit(q,distinct_transport)["retained_conflicts"])
    def test_duplicate_url_detected(self):
        self.assertIn("REUSED_ACQUISITION_URL",
                      audit(requests(),distinct_transport)["retained_conflicts"])
    def test_expected_hash_parity_pass(self):
        q=requests()[0];q["expected_sha256"]=h("read-only acquired bytes")
        self.assertTrue(acquire(q,transport)["expected_digest_matches"])
    def test_expected_hash_mismatch_hold(self):
        q=requests()[0];q["expected_sha256"]="f"*64
        self.assertEqual(acquire(q,transport)["acquisition_state"],
                         "SOURCE_DIGEST_MISMATCH")
    def test_hash_mismatch_not_counted(self):
        q=requests()
        for r in q:r["expected_sha256"]="f"*64
        self.assertEqual(audit(q,transport)["bounded_public_retrievals_observed"],0)
    def test_http_error_is_not_observation(self):
        self.assertEqual(acquire(requests()[0],bad_transport)["acquisition_state"],
                         "HTTP_STATUS_OR_EMPTY_BODY")
    def test_http_error_is_not_counted(self):
        self.assertEqual(audit(requests(),bad_transport)["bounded_public_retrievals_observed"],0)
    def test_empty_body_not_evidence(self):
        r=acquire(requests()[0],lambda url:(200,{},b""))
        self.assertEqual(r["acquisition_state"],"HTTP_STATUS_OR_EMPTY_BODY")
    def test_network_error_remains_failure(self):
        def failure(url):raise TimeoutError("unavailable")
        r=acquire(requests()[0],failure)
        self.assertEqual(r["failure_type"],"TimeoutError")
        self.assertEqual(r["acquisition_state"],"ACQUISITION_FAILED")
    def test_byte_limit_enforced(self):
        r=acquire(requests()[0],lambda u:(200,{},b"x"*(MAX_BYTES+1)))
        self.assertEqual(r["acquisition_state"],"ACQUISITION_FAILED")
    def test_byte_limit_exactly_allowed(self):
        r=acquire(requests()[0],lambda u:(200,{},b"x"*MAX_BYTES))
        self.assertEqual(r["byte_length"],MAX_BYTES)
    def test_redirect_is_not_followed_by_probe(self):
        r=acquire(requests()[0],lambda u:(302,{"location":"https://elsewhere.test"},b""))
        self.assertEqual(r["acquisition_state"],"HTTP_STATUS_OR_EMPTY_BODY")
    def test_http_rejected(self):
        with self.assertRaises(ValueError):validate_target("http://github.com/x")
    def test_external_domain_rejected(self):
        with self.assertRaises(ValueError):validate_target("https://example.org/x")
    def test_domain_suffix_trick_rejected(self):
        with self.assertRaises(ValueError):validate_target("https://github.com.evil.test/x")
    def test_userinfo_rejected(self):
        with self.assertRaises(ValueError):validate_target("https://name@github.com/x")
    def test_nonstandard_port_rejected(self):
        with self.assertRaises(ValueError):validate_target("https://github.com:8080/x")
    def test_fragment_rejected(self):
        with self.assertRaises(ValueError):validate_target("https://github.com/x#fragment")
    def test_empty_path_rejected(self):
        with self.assertRaises(ValueError):validate_target("https://github.com/")
    def test_allowlist_hosts(self):
        for host in ALLOWED:
            self.assertEqual(validate_target("https://"+host+"/x"),
                             "https://"+host+"/x")
    def test_invalid_declared_source_rejected(self):
        q=requests()[0];q["declared_source_root"]="INDEPENDENT"
        with self.assertRaises(ValueError):validate_request(q)
    def test_invalid_challenge_sha_rejected(self):
        q=requests()[0];q["challenge_nonce_sha256"]="not-a-hash"
        with self.assertRaises(ValueError):validate_request(q)
    def test_invalid_expected_sha_rejected(self):
        q=requests()[0];q["expected_sha256"]="0"
        with self.assertRaises(ValueError):validate_request(q)
    def test_missing_request_rejected(self):
        with self.assertRaises(ValueError):audit(requests()[:2],transport)
    def test_fourth_request_rejected(self):
        with self.assertRaises(ValueError):audit(requests()+requests()[:1],transport)
    def test_wrong_transport_type_not_success(self):
        r=acquire(requests()[0],lambda u:(200,{},"not-bytes"))
        self.assertEqual(r["acquisition_state"],"ACQUISITION_FAILED")
    def test_status_forgery_not_success(self):
        r=acquire(requests()[0],lambda u:(999,{},b"fake"))
        self.assertEqual(r["acquisition_state"],"ACQUISITION_FAILED")
    def test_signed_authority_never_from_download(self):
        r=audit(requests(),transport)
        self.assertEqual(r["status"],HOLD)
        self.assertFalse(r["release_authorized"])
        self.assertFalse(r["fork_selected"])
        self.assertFalse(r["recovery_authorized"])

if __name__=="__main__":unittest.main()
