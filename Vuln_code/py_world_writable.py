"""Intentionally vulnerable scanner sample. Do not make files world-writable."""

import os


def loosen_permissions(path):
    os.chmod(path, 0o777)
