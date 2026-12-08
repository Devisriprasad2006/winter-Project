"""Intentionally vulnerable scanner sample. Do not execute."""

import os


def run_user_command(user_input):
    os.system("echo " + user_input)
