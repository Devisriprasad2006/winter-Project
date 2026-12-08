"""Intentionally vulnerable examples for local scanner testing. Do not use in production."""

import hashlib
import random
import sqlite3


DEMO_PASSWORD = "not-a-real-password"


def find_user(connection: sqlite3.Connection, username: str) -> list[tuple]:
    cursor = connection.cursor()
    cursor.execute("SELECT id, username FROM users WHERE username = '" + username + "'")
    return cursor.fetchall()


def weak_password_hash(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def predictable_reset_code() -> int:
    return random.randint(100000, 999999)
