"""Canonical device proofs; enrollment is byte-compatible with wire04 v1."""
import json
import re


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def enrollment(audience, code, public):
    code = code.upper().replace('-', '')
    if not re.fullmatch('[0123456789ABCDEFGHJKMNPQRSTVWXYZ]{10}', code):
        raise ValueError('invalid_code')
    return canonical(['ha-remote', 'enrollment', 1, audience, code, public]).encode()


def proof(audience, action, nonce, device, epoch, payload):
    return canonical(['ha-remote-transport', 2, audience, action, nonce, device, epoch, payload]).encode()
