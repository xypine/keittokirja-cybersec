import time
from flask import request, render_template, redirect, Blueprint, flash, current_app

from lib.auth import (
    CREDENTIAL_CHECK_OK,
    try_login,
    create_credentials,
    forget_session,
)
from server import get_db

auth = Blueprint("auth", __name__)
failed_logins = {}


@auth.route("/login")
def login_form():
    return render_template("auth/login.html")


@auth.route("/login", methods=["POST"])
def login():
    db = get_db()

    username = request.form["username"]
    password = request.form["password"]

    # Flaw 4 (A07:2021 - Identification and Authentication Failures): no login rate limit
    # Fix: comment the 3 lines below and uncomment the block after
    result = try_login(db, username, password)
    if result == CREDENTIAL_CHECK_OK:
        return redirect("/")
    # key = f"{request.remote_addr}:{username}"
    # now = time.time()
    # recent = [t for t in failed_logins.get(key, []) if now - t < 300]
    # if len(recent) >= 5:
    #     flash("Too many failed login attempts. Please try again later.", "error")
    #     return render_template("auth/login.html"), 429
    # result = try_login(db, username, password)
    # if result == CREDENTIAL_CHECK_OK:
    #     failed_logins.pop(key, None)
    #     return redirect("/")
    # recent.append(now)
    # failed_logins[key] = recent

    # Flaw 5 (A09:2021 - Security Logging and Monitoring Failures): failed logins not logged
    # Fix: uncomment below
    # current_app.logger.warning(f"Failed login for '{username}' from {request.remote_addr}")
    flash("Wrong username or password", "error")
    return redirect("/login")


@auth.route("/logout")
def logout():
    forget_session()
    return redirect("/")


@auth.route("/register")
def register_form():
    return render_template("auth/register.html")


@auth.route("/register", methods=["POST"])
def register():
    db = get_db()

    username = request.form["username"]
    password1 = request.form["password1"]
    password2 = request.form["password2"]

    if password1 != password2:
        flash("Passwords don't match.", "error")
        return redirect("/register")

    # Flaw 4 (A07:2021 - Identification and Authentication Failures): no password policy
    # Fix: uncomment below
    # common_passwords = {"password123", "1234567890", "qwerty12345", "salasana123", "administrator"}
    # if len(password1) < 10 or password1.lower() in common_passwords:
    #     flash("Password must be at least 10 characters and not a common password.", "error")
    #     return redirect("/register")

    result = create_credentials(db, username, password1)
    if result:
        # Flaw 5 (A09:2021 - Security Logging and Monitoring Failures): registrations not logged
        # Fix: uncomment below
        # current_app.logger.info(f"User registered: '{username}' from {request.remote_addr}")
        flash("User created, you can now log in!", "success")
        return redirect("/login")

    flash("Error creating user, maybe the username is already taken?", "error")
    return redirect("/register")
