import hashlib
from werkzeug.security import generate_password_hash, check_password_hash
from sqlite3 import Connection
from flask import session

from lib.csrf import CSRF_KEY, implant_csrf_token


def create_credentials(db: Connection, username: str, password: str):
    # Flaw 2 (A02:2021 - Cryptographic Failures): unsalted MD5 hash
    # Fix: swap to generate_password_hash below
    password_hash = hashlib.md5(password.encode()).hexdigest()
    # password_hash = generate_password_hash(password)

    try:
        db.execute(
            """
            INSERT INTO user (username, password_hash, verified) VALUES (?, ?, 1)
            """,
            [username, password_hash],
        )
        db.commit()
        return True
    except Exception as e:
        print("Error creating user:", e)
        pass

    return False


CREDENTIAL_CHECK_OK = 0
CREDENTIAL_CHECK_WRONG_DETAILS = 1
CREDENTIAL_CHECK_ERROR = 2


def try_login(db: Connection, username: str, password: str):
    try:
        [user_id, password_hash] = db.execute(
            """
            SELECT id, password_hash FROM user WHERE username = ?
            """,
            [username],
        ).fetchone()

        # Flaw 2 (A02:2021 - Cryptographic Failures): unsalted MD5 check
        # Fix: swap to check_password_hash below
        password_matches = password_hash == hashlib.md5(password.encode()).hexdigest()
        # password_matches = check_password_hash(password_hash, password)

        if password_matches:
            session["user_id"] = user_id
            session["username"] = username
            implant_csrf_token()
            return CREDENTIAL_CHECK_OK
    except Exception as e:
        print("Error logging in:", e)
        return CREDENTIAL_CHECK_ERROR

    return CREDENTIAL_CHECK_WRONG_DETAILS


def forget_session():
    del session["user_id"]
    del session["username"]
    del session[CSRF_KEY]
