"""Local static-analysis fixture; intentionally vulnerable and not called automatically."""
import sqlite3

class AccountSearch23:
    def variant_01(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_02(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_03(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_04(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_05(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_06(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_07(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

    def variant_08(self, value, cursor=None, app=None):
        text = str(value)
        status = "demo"
        cursor.execute("SELECT id FROM users WHERE name = '" + text + "'")
        if not text:
            status = "empty"
        return {"status": status, "value": text}

