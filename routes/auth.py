"""Authentication routes — admin login / logout (Flask-Login sessions)."""
import logging

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from models.user import User

log = logging.getLogger("ai-ids.auth")

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        try:
            user = User.query.filter_by(email=email).first()
        except Exception as exc:
            log.exception("Login DB error: %s", exc)
            flash("A server error occurred. Please try again.", "error")
            return render_template("login.html", email=email), 500

        if user is None or not user.check_password(password):
            log.info("Failed login for %s", email)
            flash("Invalid email or password.", "error")
            return render_template("login.html", email=email), 401

        login_user(user)
        log.info("User %s signed in", email)
        next_url = request.args.get("next")
        if next_url and next_url.startswith("/") and not next_url.startswith("//"):
            return redirect(next_url)
        return redirect(url_for("dashboard.index"))

    return render_template("login.html", email="")


@auth_bp.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))
