#!/usr/bin/env python3
"""Strict, side-effect-free syntax/semantic checks for disabled YKD-12 candidate4.

This produces no approval capability. It cannot verify independent enrollment,
issuer/SEP/CTAP signatures, TUF signatures, trusted clocks or durable consumption.
All of those remain mandatory at a future independently guarded signer boundary.
"""
import argparse
import copy
import hashlib
import json
import re
from pathlib import Path

MAX_WIRE = 256 * 1024
MAX_INTEGER = (1 << 53) - 1
SCHEMAS = Path(__file__).resolve().parents[1] / 'docs/remediation/yubikey-execution-20261115/agent3/protocol-candidate'


class Refused(ValueError):
    """Constant, public diagnostic; never includes request contents."""


def require(condition, code):
    if not condition:
        raise Refused(code)


def _integer(text):
    require(len(text) <= 17, 'CANDIDATE_INTEGER')
    value = int(text)
    # COSE algorithm literals are the only negative application integers.
    require(-8 <= value <= MAX_INTEGER, 'CANDIDATE_INTEGER')
    return value


def _forbid_number(_text):
    raise Refused('CANDIDATE_NUMBER')


def _members(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'CANDIDATE_DUPLICATE_MEMBER')
        result[key] = value
    return result


def canonical(value):
    """RFC8785 for this integer-only application profile, with UTF16 key order."""
    def encode(item):
        if item is None:
            return 'null'
        if type(item) is bool:
            return 'true' if item else 'false'
        if type(item) is int:
            require(-8 <= item <= MAX_INTEGER, 'CANDIDATE_INTEGER')
            return str(item)
        if type(item) is str:
            item.encode('utf-8', errors='strict')
            return json.dumps(item, ensure_ascii=False, separators=(',', ':'))
        if type(item) is list:
            return '[' + ','.join(encode(child) for child in item) + ']'
        require(type(item) is dict, 'CANDIDATE_TYPE')
        keys = sorted(item, key=lambda key: key.encode('utf-16-be', errors='strict'))
        return '{' + ','.join(encode(key) + ':' + encode(item[key]) for key in keys) + '}'
    try:
        return encode(value).encode('utf-8', errors='strict')
    except (UnicodeError, RecursionError):
        raise Refused('CANDIDATE_UNICODE_OR_DEPTH') from None


def strict_wire(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_WIRE, 'CANDIDATE_SIZE')
    try:
        value = json.loads(raw.decode('utf-8', errors='strict'), object_pairs_hook=_members,
            parse_int=_integer, parse_float=_forbid_number, parse_constant=_forbid_number)
        require(canonical(value) == raw, 'CANDIDATE_NONCANONICAL')
        return value
    except (UnicodeError, RecursionError, json.JSONDecodeError):
        raise Refused('CANDIDATE_JSON') from None


def _schema(value, schema):
    """Evaluate exactly the closed checked-in schema keyword subset."""
    supported = {'$schema', '$id', 'title', 'description', 'type', 'const', 'enum',
        'anyOf', 'properties', 'required', 'additionalProperties', 'pattern',
        'minimum', 'maximum', 'items', 'minItems', 'maxItems', 'uniqueItems'}
    require(set(schema) <= supported, 'CANDIDATE_SCHEMA_UNSUPPORTED')
    if 'anyOf' in schema:
        for option in schema['anyOf']:
            try:
                _schema(value, option)
                break
            except Refused:
                pass
        else:
            raise Refused('CANDIDATE_SCHEMA')
    if 'const' in schema:
        require(type(value) is type(schema['const']) and value == schema['const'], 'CANDIDATE_SCHEMA')
    if 'enum' in schema:
        require(any(type(value) is type(item) and value == item for item in schema['enum']), 'CANDIDATE_SCHEMA')
    kind = schema.get('type')
    types = {'object': dict, 'array': list, 'integer': int, 'string': str, 'null': type(None)}
    if kind:
        require(kind in types and type(value) is types[kind], 'CANDIDATE_SCHEMA')
    if kind == 'object':
        properties = schema['properties']
        require(set(schema.get('required', ())) <= set(value), 'CANDIDATE_SCHEMA')
        require(schema.get('additionalProperties') is False and set(value) <= set(properties), 'CANDIDATE_SCHEMA')
        for key, child in value.items():
            _schema(child, properties[key])
    if kind == 'array':
        require(schema.get('minItems', 0) <= len(value) <= schema.get('maxItems', MAX_WIRE), 'CANDIDATE_SCHEMA')
        if schema.get('uniqueItems'):
            encoded = [canonical(item) for item in value]
            require(len(set(encoded)) == len(encoded), 'CANDIDATE_SCHEMA')
        for item in value:
            _schema(item, schema['items'])
    if kind == 'integer':
        require(schema.get('minimum', 0) <= value <= schema.get('maximum', MAX_INTEGER), 'CANDIDATE_SCHEMA')
    if 'pattern' in schema:
        require(type(value) is str and re.fullmatch(schema['pattern'], value) is not None, 'CANDIDATE_SCHEMA')


def check_schema(value, name):
    # Names are fixed by the parser, never by an incoming document.
    schema = json.loads((SCHEMAS / name).read_text(encoding='utf-8'))
    _schema(value, schema)


def check_intent(intent):
    check_schema(intent, 'schema.json')
    scope, metadata, links = intent['scope'], intent['metadata'], intent['linked_metadata']
    if intent['purpose'] == 'unquarantine':
        require(not metadata and not links and intent['root_policy'] is None, 'CANDIDATE_RECOVERY_SCOPE')
        require(all(scope[key] is not None for key in ('host_sha256', 'boot_sha256',
            'incident_sha256', 'release_policy_sha256')), 'CANDIDATE_RECOVERY_SCOPE')
        return
    require(all(scope[key] is None for key in ('host_sha256', 'boot_sha256',
        'incident_sha256', 'release_policy_sha256')), 'CANDIDATE_PUBLICATION_SCOPE')
    require(scope['fleet_sha256'] is not None and scope['namespace_sha256'] is not None,
        'CANDIDATE_PUBLICATION_SCOPE')
    require(len(metadata) == 1, 'CANDIDATE_STAGE')
    role = metadata[0]
    require(role['new_version'] > role['base_version'], 'CANDIDATE_VERSION')
    if role['role'] == 'root':
        require(role['new_version'] == role['base_version'] + 1 and intent['root_policy'] is not None,
            'CANDIDATE_ROOT')
        root = intent['root_policy']
        require(root['old_root_sha256'] != root['new_root_sha256'], 'CANDIDATE_ROOT')
    else:
        require(intent['root_policy'] is None, 'CANDIDATE_ROOT')
    child = {'snapshot': 'targets', 'timestamp': 'snapshot'}.get(role['role'])
    require(len(links) == (1 if child else 0), 'CANDIDATE_STAGE')
    if child:
        require(links[0]['role'] == child, 'CANDIDATE_STAGE')


def constraints_digest(intent):
    value = copy.deepcopy(intent)
    value['authority_ticket_sha256'] = '0' * 64
    return hashlib.sha256(canonical(value)).hexdigest()


def check_attachment_bytes(intent, attachments):
    """Exact complete child-envelope commitments; not TUF trust verification."""
    check_intent(intent)
    links = intent['linked_metadata']
    require(set(attachments) == {link['envelope_sha256'] for link in links}, 'CANDIDATE_ATTACHMENTS')
    for link in links:
        raw = attachments[link['envelope_sha256']]
        require(type(raw) is bytes and len(raw) == link['envelope_bytes']
            and hashlib.sha256(raw).hexdigest() == link['envelope_sha256'], 'CANDIDATE_ATTACHMENTS')


def check_proof(proof):
    check_schema(proof, 'proof-envelope.schema.json')
    intent, context = proof['intent'], proof['context']
    freshness = proof['freshness']
    certificate = freshness['certificate']
    check_intent(intent)
    for key in ('publication_id', 'repository_id', 'purpose', 'policy_sha256',
        'policy_version', 'authority_generation'):
        require(intent[key] == certificate[key], 'CANDIDATE_BINDING')
    for key in ('publication_id', 'policy_sha256', 'nonce_sha256', 'stage'):
        require(context[key] == certificate[key], 'CANDIDATE_BINDING')
    require(hashlib.sha256(canonical(freshness)).hexdigest() == intent['authority_ticket_sha256'],
        'CANDIDATE_TICKET')
    require(constraints_digest(intent) == certificate['intent_constraints_sha256'], 'CANDIDATE_CONSTRAINTS')
    require(certificate['issued_utc_ms'] <= certificate['not_before_utc_ms'] < certificate['expires_utc_ms']
        and certificate['expires_utc_ms'] - certificate['issued_utc_ms'] <= 10_000, 'CANDIDATE_FRESHNESS')
    require(hashlib.sha256(bytes.fromhex(proof['credential_id_hex'])).hexdigest()
        == context['credential_id_sha256'], 'CANDIDATE_CREDENTIAL')
    # Canonical low-s P256 encoding; actual SEP verification remains mandatory.
    order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    signature = bytes.fromhex(proof['sep_signature_hex'])
    require(0 < int.from_bytes(signature[:32], 'big') < order
        and 0 < int.from_bytes(signature[32:], 'big') <= order // 2, 'CANDIDATE_SEP_ENCODING')
    if proof['algorithm'] == -8:
        require(len(bytes.fromhex(proof['assertion_signature_hex'])) == 64, 'CANDIDATE_CTAP_ENCODING')


def check_bundle(bundle):
    check_schema(bundle, 'publication-bundle.schema.json')
    check_proof(bundle['final_dispatch'])
    context = bundle['final_dispatch']['context']
    require(context['stage'] == 'final-dispatch' and context['publication_id'] == bundle['publication_id'],
        'CANDIDATE_DISPATCH')
    # Stored approval lookup, exact operation equality, threshold, revocation
    # and current independently authenticated time are deliberately not inferred.


def validate_wire(raw, kind):
    value = strict_wire(raw)
    {'intent': check_intent, 'proof': check_proof, 'bundle': check_bundle}[kind](value)
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=('intent', 'proof', 'bundle'))
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    try:
        with args.path.open('rb') as source:
            raw = source.read(MAX_WIRE + 1)
        validate_wire(raw, args.kind)
    except (OSError, Refused):
        print('CANDIDATE_REFUSED; no authorization or signing performed')
        return 1
    print('CANDIDATE_SYNTAX_SEMANTICS_PASS; no authorization or signing performed')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
