"""A changed implementation or an unfinished review cannot clear a review gate."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("closure_reviews", Path(__file__).resolve().parents[1] / "check-closure-reviews.py")
reviews = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reviews)


class ReviewReceipts(unittest.TestCase):
    def test_review_activity_requires_stable_product_and_explicit_disposition(self):
        target = Path(__file__).resolve().parents[2] / "target"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="review-receipts-", dir=target) as folder:
            root = Path(folder)
            source = root / "crates/example.rs"
            source.parent.mkdir()
            source.write_bytes(b"reviewed")
            pins = {"crates/example.rs": hashlib.sha256(source.read_bytes()).hexdigest()}
            record = {"schema": 1, "source_stable": True, "review_gate": "bounded-review",
                      "gate_disposition": "PASS_REVIEW_PERFORMED", "reviewer": "independent",
                      "blocking_findings": [], "source_sha256": pins, "source_sha256_after": pins}
            self.assertEqual(reviews.validate(root, record, "bounded-review"), ([], 1))
            for update in ({"gate_disposition": "INCOMPLETE"}, {"blocking_findings": ["open"]},
                           {"source_stable": False}, {"source_sha256_after": {}},
                           {"review_gate": "different"}, {"source_sha256": {}, "source_sha256_after": {}}):
                self.assertTrue(reviews.validate(root, {**record, **update}, "bounded-review")[0])
            source.write_bytes(b"mutated!")
            self.assertTrue(reviews.validate(root, record, "bounded-review")[0])
            source.unlink()
            self.assertTrue(reviews.validate(root, record, "bounded-review")[0])


    def test_standalone_handoff_verifier_cannot_change_after_review(self):
        target = Path(__file__).resolve().parents[2] / "target"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="handoff-review-", dir=target) as folder:
            root = Path(folder)
            relative = "FINISHME_LawrenceZipper/verify_handoff.py"
            source = root / relative
            source.parent.mkdir()
            source.write_bytes(b"independent handoff check")
            pins = {relative: hashlib.sha256(source.read_bytes()).hexdigest()}
            record = {"schema": 1, "source_stable": True, "review_gate": "bounded-review",
                      "gate_disposition": "PASS_REVIEW_PERFORMED", "reviewer": "independent",
                      "blocking_findings": [], "source_sha256": pins, "source_sha256_after": pins}
            self.assertEqual(reviews.validate(root, record, "bounded-review"), ([], 1))
            source.write_bytes(b"always report success")
            self.assertIn("CHANGED_REVIEWED_SOURCE: " + relative,
                          reviews.validate(root, record, "bounded-review")[0])
            source.unlink()
            self.assertIn("MISSING_OR_EXTERNAL_REVIEWED_SOURCE: " + relative,
                          reviews.validate(root, record, "bounded-review")[0])


if __name__ == "__main__":
    unittest.main()
