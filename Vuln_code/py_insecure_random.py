"""Intentionally vulnerable scanner sample. Do not use for security tokens."""

import random


def make_reset_code():
    return random.randint(100000, 999999)
