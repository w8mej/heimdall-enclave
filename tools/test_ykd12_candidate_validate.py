"""Disabled candidate parser regressions; software fixtures are not approvals."""
import copy
import hashlib
import json
import unittest
from pathlib import Path

import ykd12_candidate_validate as candidate


class CandidateParserTests(unittest.TestCase):
    def intent(self):
        vector = json.loads((candidate.SCHEMAS / 'vector-2.json').read_text())
        return vector['intent']

    def proof(self):
        vector = json.loads((candidate.SCHEMAS / 'vector-2.json').read_text())
        intent, context = vector['intent'], vector['context']
        credential = bytes([1] * 32)
        context['credential_id_sha256'] = hashlib.sha256(
            credential).hexdigest()
        certificate = {key: intent[key] for key in ('publication_id', 'repository_id', 'purpose',
                                                    'policy_sha256', 'policy_version', 'authority_generation')}
        certificate.update(protocol='depot.approval-freshness.v2', issued_utc_ms=100,
                           not_before_utc_ms=100, expires_utc_ms=10_100, nonce_sha256=context['nonce_sha256'],
                           intent_constraints_sha256=candidate.constraints_digest(intent), stage=context['stage'])
        freshness = dict(certificate=certificate, issuer_key_sha256='12' * 32,
                         signature_ed25519_hex='34' * 64)
        intent['authority_ticket_sha256'] = hashlib.sha256(
            candidate.canonical(freshness)).hexdigest()
        return dict(protocol='depot.custodian-proof.v2', intent=intent, context=context,
                    freshness=freshness, sep_signature_hex='42' * 64, credential_id_hex=credential.hex(),
                    authenticator_data_hex='00' * 32 + '05' + '00000001', algorithm=-8,
                    assertion_signature_hex='56' * 64)

    def refuses(self, value, kind='intent'):
        with self.assertRaises(candidate.Refused):
            candidate.validate_wire(candidate.canonical(value), kind)

    def test_frozen_vector_and_strict_lexical_refusals(self):
        vector = json.loads((candidate.SCHEMAS / 'vector-2.json').read_text())
        raw = bytes.fromhex(vector['intent_jcs_hex'])
        self.assertEqual(candidate.validate_wire(
            raw, 'intent'), vector['intent'])
        for raw in (raw + b'\n', b'{"x":1,"x":2}', b'{"x":{"y":1,"y":2}}',
                    b'{"x":1.0}', b'{"x":1e0}', b'{"x":NaN}', b'{"x":-0}',
                    b'{"x":9007199254740992}', b'{"x":' + b'9' * 5000 + b'}',
                    b'{"x":"\\ud800"}', b'{"x":"\xff"}', b'[' *
                    1100 + b']' * 1100,
                    b'x' * (candidate.MAX_WIRE + 1)):
            with self.subTest(raw_length=len(raw)):
                with self.assertRaises(candidate.Refused):
                    candidate.strict_wire(raw)

    def test_closed_fields_integer_types_and_scope_matrix(self):
        for change in ('unknown', 'missing', 'uppercase', 'boolean', 'negative', 'host', 'empty-role'):
            value = self.intent()
            if change == 'unknown':
                value['caller_threshold'] = 1
            if change == 'missing':
                del value['linked_metadata']
            if change == 'uppercase':
                value['policy_sha256'] = 'AA' * 32
            if change == 'boolean':
                value['policy_version'] = True
            if change == 'negative':
                value['policy_version'] = -7
            if change == 'host':
                value['scope']['host_sha256'] = 'ab' * 32
            if change == 'empty-role':
                value['metadata'] = []
            self.refuses(value)
        recovery = self.intent()
        recovery.update(purpose='unquarantine', metadata=[],
                        linked_metadata=[], root_policy=None)
        for key in ('host_sha256', 'boot_sha256', 'incident_sha256', 'release_policy_sha256'):
            recovery['scope'][key] = '12' * 32
        candidate.validate_wire(candidate.canonical(recovery), 'intent')
        recovery['scope']['incident_sha256'] = None
        self.refuses(recovery)

    def test_role_versions_root_and_exact_child_bytes(self):
        value = self.intent()
        value['metadata'][0]['new_version'] = value['metadata'][0]['base_version']
        self.refuses(value)
        value = self.intent()
        value['metadata'][0]['role'] = 'root'
        self.refuses(value)
        value['root_policy'] = {key: '12' * 32 for key in ('old_root_sha256', 'new_root_sha256',
                                                           'old_signer_policy_sha256', 'new_signer_policy_sha256')}
        value['root_policy']['new_root_sha256'] = '34' * 32
        candidate.validate_wire(candidate.canonical(value), 'intent')
        value['metadata'][0]['new_version'] += 1
        self.refuses(value)
        for role, child in (('snapshot', 'targets'), ('timestamp', 'snapshot')):
            value = self.intent()
            value['metadata'][0]['role'] = role
            self.refuses(value)
            raw = b'{"signatures":[],"signed":{"_type":"' + child.encode() + b'"}}'
            digest = hashlib.sha256(raw).hexdigest()
            value['linked_metadata'] = [
                dict(role=child, version=1, envelope_sha256=digest, envelope_bytes=len(raw))]
            candidate.validate_wire(candidate.canonical(value), 'intent')
            candidate.check_attachment_bytes(value, {digest: raw})
            for attachments in ({}, {digest: raw + b' '}, {'00' * 32: raw}):
                with self.assertRaises(candidate.Refused):
                    candidate.check_attachment_bytes(value, attachments)
            value['linked_metadata'][0]['role'] = 'snapshot' if child == 'targets' else 'targets'
            self.refuses(value)

    def test_proof_cross_bindings_and_encoding_are_checked_without_granting_authority(self):
        # Synthetic invalid signatures deliberately pass only syntax/semantics.
        proof = self.proof()
        candidate.validate_wire(candidate.canonical(proof), 'proof')
        for mutation in ('intent', 'context', 'certificate', 'ticket', 'credential', 'high-s', 'short-eddsa'):
            value = copy.deepcopy(proof)
            if mutation == 'intent':
                value['intent']['metadata'][0]['signed_body_bytes'] += 1
            if mutation == 'context':
                value['context']['publication_id'] = '00' * 32
            if mutation == 'certificate':
                value['freshness']['certificate']['nonce_sha256'] = '00' * 32
            if mutation == 'ticket':
                value['intent']['authority_ticket_sha256'] = '00' * 32
            if mutation == 'credential':
                value['credential_id_hex'] = '02'
            if mutation == 'high-s':
                value['sep_signature_hex'] = 'ff' * 64
            if mutation == 'short-eddsa':
                value['assertion_signature_hex'] = '56' * 65
            self.refuses(value, 'proof')

    def test_freshness_and_final_dispatch_shape(self):
        proof = self.proof()
        for issued, before, expires in ((100, 99, 200), (100, 100, 100), (100, 100, 10_101)):
            value = copy.deepcopy(proof)
            certificate = value['freshness']['certificate']
            certificate.update(issued_utc_ms=issued,
                               not_before_utc_ms=before, expires_utc_ms=expires)
            value['intent']['authority_ticket_sha256'] = hashlib.sha256(
                candidate.canonical(value['freshness'])).hexdigest()
            self.refuses(value, 'proof')
        bundle = dict(protocol='depot.publication-bundle.v2', publication_id=proof['intent']['publication_id'],
                      administrative_approval_ids=['ab' * 32], final_dispatch=proof)
        self.refuses(bundle, 'bundle')
        proof['context']['stage'] = 'final-dispatch'
        proof['freshness']['certificate']['stage'] = 'final-dispatch'
        proof['intent']['authority_ticket_sha256'] = hashlib.sha256(
            candidate.canonical(proof['freshness'])).hexdigest()
        candidate.validate_wire(candidate.canonical(bundle), 'bundle')
        bundle['administrative_approval_ids'] *= 2
        self.refuses(bundle, 'bundle')


if __name__ == '__main__':
    unittest.main()
