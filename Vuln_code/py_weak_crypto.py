"""Intentionally vulnerable scanner sample. Do not use for password storage."""

import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
