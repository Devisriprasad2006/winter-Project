"""Intentionally vulnerable scanner sample. Never deserialize untrusted data."""

import pickle


def load_payload(payload):
    return pickle.loads(payload)
