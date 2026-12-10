import logging
from os import environ
from flask import Flask, flash, request, redirect, render_template, session


from lib.db import close_db, get_db
from lib.errors import CSRFError, UserError
from server.auth import auth
from server.ingredients import ingredients
from server.recipes import recipes

# Flask boilerplate to get context & global data up and running

app = Flask(__name__, template_folder="../templates", static_folder="../static")
app.secret_key = environ["SECRET_KEY"]

# Flaw 5 (A09:2021 - Security Logging and Monitoring Failures): no security logging
# Fix: uncomment below
# app.logger.setLevel(logging.INFO)


@app.errorhandler(UserError)
def handle_user_error(e):
    flash(str(e), "error")
    return redirect(request.referrer or "/")


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    # Flaw 5 (A09:2021 - Security Logging and Monitoring Failures): CSRF failures not logged
    # Fix: uncomment below
    # app.logger.warning(
    #     f"CSRF failure from {request.remote_addr} (user={session.get('username')}, path={request.path})"
    # )
    return "Forbidden", 403


# Flaw 5 (A09:2021 - Security Logging and Monitoring Failures): 403 responses not logged
# Fix: uncomment below
# @app.errorhandler(403)
# def handle_forbidden(e):
#     app.logger.warning(
#         f"403 forbidden for {request.remote_addr} (user={session.get('username')}, path={request.path})"
#     )
#     return e


@app.context_processor
def inject_nav_items():
    current_endpoint = request.endpoint or "unknown"

    nav_items = [
        {
            "url": "/ingredients",
            "label": "Ingredients",
            "endpoint": "ingredients",
            "active": current_endpoint.startswith("ingredients"),
        },
        {
            "url": "/recipes",
            "label": "Recipes",
            "endpoint": "recipes",
            "active": current_endpoint.startswith("recipes"),
        },
    ]

    return dict(nav_items=nav_items)


app.teardown_appcontext(close_db)


# All normal routes
app.register_blueprint(auth)
app.register_blueprint(ingredients)
app.register_blueprint(recipes)


# Homepage
from lib.recipes import RecipeListing


@app.route("/")
def index():
    recipes = RecipeListing.get(get_db(), limit=6)
    return render_template("home.html", top_picks=recipes)
