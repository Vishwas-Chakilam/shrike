"""HTML pages."""

import hashlib
import hmac
import os
import secrets
from html import escape

from shop import database
from shop.router import Response, Router

STAFF = "staff"
SALT = secrets.token_bytes(16)


def hashed(password):
    return hashlib.scrypt(password.encode(), salt=SALT, n=2**14, r=8, p=1)


# Without a configured password nobody can sign in.
STAFF_HASH = hashed(os.environ.get("SHOP_STAFF_PASSWORD") or secrets.token_urlsafe(24))
signed_in = set()

pages = Router()


def page(title, content, status=200):
    return Response(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{escape(title)} - Webshop</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/static/style.css">
</head><body><nav><a href="/">Home</a> <a href="/products">Products</a> <a href="/contact">Contact</a>
<a href="/login">Staff</a></nav><main><h1>{escape(title)}</h1>{content}</main></body></html>""", status)


@pages.route("/")
def home(request):
    response = page("Tea and coffee", "<p>Freshly roasted, quickly delivered.</p>")
    if "session" not in request.cookies:
        response.set_cookie("session", secrets.token_urlsafe(16))
    return response


@pages.route("/products")
def products(request):
    text = request.args.get("q", "")
    rows = "".join(f"<li>{escape(row['name'])}: {row['price'] / 100:.2f}</li>" for row in database.search(text))
    return page("Products", f"""<form action="/products"><label for="q">Name</label>
<input id="q" name="q" value="{escape(text)}"><button>Search</button></form><ul>{rows}</ul>""")


@pages.route("/contact")
def contact(request):
    return page("Contact", """<form action="/contact" method="post" name="feedback">
<input name="name" placeholder="Your name" required><textarea name="question" placeholder="Your question"></textarea>
<button>Submit</button></form>""")


@pages.route("/contact", "POST")
def contacted(request):
    if not request.form.get("name"):
        return page("Contact", "<p>Please tell us your name.</p>", 400)
    return page("Thank you", f"<p>We will answer soon, {escape(request.form['name'])}.</p>")


@pages.route("/login")
def login(request):
    return page("Staff area", """<form action="/login" method="post"><label for="user">User</label>
<input id="user" name="user" required><label for="password">Password</label>
<input id="password" name="password" type="password" required><button>Sign in</button></form>""")


@pages.route("/login", "POST")
def check_login(request):
    name, password = request.form.get("user"), request.form.get("password")
    if not name or not password:
        return page("Staff area", "<p>User and password are required.</p>", 400)
    if name != STAFF or not hmac.compare_digest(hashed(password), STAFF_HASH):
        return page("Staff area", "<p>Wrong user or password.</p>", 401)
    token = secrets.token_urlsafe(32)
    signed_in.add(token)
    response = page("Staff area", "<p>You are signed in.</p>")
    response.set_cookie("session", token)
    return response
