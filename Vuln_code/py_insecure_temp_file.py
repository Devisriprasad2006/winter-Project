"""Intentionally vulnerable scanner sample. Do not use for temporary files."""

import tempfile


def make_temp_path():
    return tempfile.mktemp()
