"""RUST-158 shared native-Rust/Python decision parity vectors.

This test is an independently implemented Python oracle of the bounded Rust
decision rules. Rust tests consume the exact same fixture text. It does not
claim byte-for-byte parity with RUST-157's broader ledger, and neither runtime
authenticates external witness custody.
"""
from pathlib import Path
import unittest

FIXTURE=Path(__file__).resolve().parents[1]/"neuroscape-core"/"tests"/"witness_rotation_parity_rust158.txt"

def reference(predecessor,epoch,head,response,nonce,forged):
    malformed=not predecessor or len(predecessor)>128 or not predecessor.isascii()
    mismatch=malformed or predecessor!="w0"
    rollback=epoch<1
    fork=epoch==1 and head!="head1"
    if forged:decision="REJECT_FALSE_CUSTODY"
    elif mismatch:decision="REJECT_ALIAS_ANCESTRY"
    elif rollback:decision="REJECT_SOURCE_ROLLBACK"
    elif fork:decision="REJECT_SAME_EPOCH_FORK"
    else:decision="HOLD_UNVERIFIED_EXTERNAL_WITNESS"
    return decision,response=="r1"

def vectors():
    result=[]
    for line in FIXTURE.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):continue
        parts=line.split("|")
        if len(parts)!=8:raise ValueError("fixture column mismatch")
        pred,epoch,head,response,nonce,forged,expected,replay=parts
        result.append((pred,int(epoch),head,response,nonce,forged=="1",expected,replay=="1"))
    return result

class NativeWitnessRotationParityRUST158(unittest.TestCase):
    def test_fixture_present(self):
        self.assertTrue(FIXTURE.is_file())
    def test_ten_vectors(self):
        self.assertEqual(len(vectors()),10)
    def test_reference_matches_shared_native_oracle(self):
        for pred,epoch,head,response,nonce,forged,expected,replay in vectors():
            with self.subTest(epoch=epoch,head=head,predecessor=pred):
                self.assertEqual(reference(pred,epoch,head,response,nonce,forged),
                                 (expected,replay))
    def test_all_decision_classes_present(self):
        self.assertEqual({item[6] for item in vectors()},
            {"HOLD_UNVERIFIED_EXTERNAL_WITNESS",
             "REJECT_ALIAS_ANCESTRY","REJECT_SOURCE_ROLLBACK",
             "REJECT_SAME_EPOCH_FORK","REJECT_FALSE_CUSTODY"})
    def test_replayed_response_with_rotated_alias(self):
        self.assertEqual(reference("w0",2,"head2","r1","n2",False),
                         ("HOLD_UNVERIFIED_EXTERNAL_WITNESS",True))
    def test_replay_never_promotes_custody(self):
        self.assertTrue(all(item[6].startswith(("HOLD_","REJECT_")) for item in vectors()))
    def test_root_release_never_declared(self):
        self.assertNotIn("RELEASE_AUTHORIZED",str(vectors()))
    def test_forged_claim_precedence(self):
        self.assertEqual(reference("wrong",0,"head2","r1","n1",True)[0],
                         "REJECT_FALSE_CUSTODY")
    def test_predecessor_precedence_over_rollback(self):
        self.assertEqual(reference("wrong",0,"head2","r1","n1",False)[0],
                         "REJECT_ALIAS_ANCESTRY")
    def test_same_epoch_matching_head_hold(self):
        self.assertEqual(reference("w0",1,"head1","r2","n2",False)[0],
                         "HOLD_UNVERIFIED_EXTERNAL_WITNESS")
    def test_same_epoch_conflicting_head_reject(self):
        self.assertEqual(reference("w0",1,"head2","r2","n2",False)[0],
                         "REJECT_SAME_EPOCH_FORK")
    def test_backward_source_reject(self):
        self.assertEqual(reference("w0",0,"head2","r2","n2",False)[0],
                         "REJECT_SOURCE_ROLLBACK")
    def test_empty_predecessor_reject(self):
        self.assertEqual(reference("",2,"head2","r2","n2",False)[0],
                         "REJECT_ALIAS_ANCESTRY")
    def test_oversize_predecessor_reject(self):
        self.assertEqual(reference("x"*129,2,"head2","r2","n2",False)[0],
                         "REJECT_ALIAS_ANCESTRY")
    def test_non_ascii_predecessor_reject(self):
        self.assertEqual(reference("é",2,"head2","r2","n2",False)[0],
                         "REJECT_ALIAS_ANCESTRY")

if __name__=="__main__":unittest.main()
