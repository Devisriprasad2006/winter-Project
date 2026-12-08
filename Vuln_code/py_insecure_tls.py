"""Intentionally vulnerable scanner sample. Do not disable TLS verification."""

import ssl


def make_unverified_context():
    return ssl._create_unverified_context()
