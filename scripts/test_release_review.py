"""Ephemeral test signers only. These signatures are never published as approval."""
import hashlib
from datetime import timedelta
import unittest
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pr0tect.coverage import fingerprint
from pr0tect.profile import Invalid
from pr0tect.publisher import public, sign
from pr0tect.store import utcnow, stamp
from review_build import BUILD, REVIEW, check, bounded_file


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.publisher = Ed25519PrivateKey.generate()
        self.reviewer = Ed25519PrivateKey.generate()
        self.subject = dict(revision='a'*40, package_sha256='b'*64)
        self.report = b'Fictional review with an open finding.'
        self.options = dict(publisher_key=public(self.publisher), reviewer_key=public(self.reviewer),
                            now=utcnow())
        self.decision = dict(subject=fingerprint(self.subject), findings=hashlib.sha256(self.report).hexdigest(),
                             reviewed_at=stamp(self.options['now']), result='findings-open')

    def packet(self, **fields):
        decision = dict(self.decision, **fields)
        return dict(build_signature=sign(self.publisher, BUILD, self.subject), assessment=decision,
                    review_signature=sign(self.reviewer, REVIEW, decision))

    def test_verify_preserves_open_findings_and_never_approves(self):
        for state in ('findings-open','reviewed'):
            result = check(self.packet(result=state),self.subject,self.report,**self.options)
            self.assertTrue(result['verified'])
            self.assertEqual(result['result'],state)
            self.assertFalse(result['deployment_authorized'])
            self.assertNotIn('Fictional',str(result))

    def test_changed_evidence_and_cross_build(self):
        for doc, build, report in [
                (self.packet(),dict(self.subject,revision='c'*40),self.report),
                (self.packet(),self.subject,b'different report'),
                (self.packet(findings=hashlib.sha256(b'').hexdigest()),self.subject,b''),
                (self.packet(subject='d'*64),self.subject,self.report),
                (self.packet(result='approve'),self.subject,self.report),
                (self.packet(reviewed_at=stamp(utcnow()+timedelta(days=1))),self.subject,self.report),
                (dict(self.packet(),review_signature='a'*128),self.subject,self.report)]:
            with self.assertRaises(Invalid):
                check(doc,build,report,**self.options)

    def test_private_report_bounds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'report'
            path.write_bytes(self.report)
            self.assertEqual(bounded_file(path, len(self.report)), self.report)
            with self.assertRaises(Invalid):
                bounded_file(path, 10)
            link = Path(directory)/'link'
            link.symlink_to(path)
            with self.assertRaises(OSError):
                bounded_file(link, 4096)

    def test_independent_anchors_required(self):
        for key in (public(self.publisher),public(Ed25519PrivateKey.generate()),'bad'):
            with self.assertRaises(Invalid):
                check(self.packet(),self.subject,self.report,**dict(self.options,reviewer_key=key))
        with self.assertRaises(Invalid):
            check(dict(self.packet(),reviewer_key=public(self.reviewer)),self.subject,self.report,**self.options)
