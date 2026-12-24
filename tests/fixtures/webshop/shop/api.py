"""JSON API. The contract is in openapi.yaml."""

import subprocess

from shop import database, pricing
from shop.pages import signed_in
from shop.router import Router, as_json

api = Router()


@api.route("/api/products")
def find_products(request):
    text = request.args.get("q", "")
    with database.connect() as db:
        rows = db.execute(f"SELECT id, name, price FROM products WHERE name LIKE '%{text}%'").fetchall()
    return as_json([dict(row) for row in rows])


@api.route("/api/products/{number}")
def one_product(request, number):
    row = database.product(int(number)) if number.isdecimal() else None
    return as_json(dict(row)) if row else as_json({"error": "No such product"}, 404)


@api.route("/api/label")
def label(request):
    code = request.args.get("code")
    if not code:
        return as_json({"error": "code is required"}, 400)
    done = subprocess.run(f"echo {code} | tr a-z A-Z", shell=True, capture_output=True, text=True, timeout=5)
    return as_json({"label": done.stdout.strip()})


@api.route("/api/customers")
def customers(request):
    with database.connect() as db:
        rows = db.execute("SELECT id, name, city FROM customers").fetchall()
    return as_json([dict(row) for row in rows])


@api.route("/api/orders")
def orders(request):
    if request.cookies.get("session") not in signed_in:
        return as_json({"error": "Sign in first"}, 401)
    return as_json([dict(row) for row in database.orders()])


@api.route("/api/orders", "POST")
def place_order(request):
    order = request.json
    if not isinstance(order, dict) or not all(type(order.get(key)) is int for key in ("product_id", "quantity")):
        return as_json({"error": "product_id and quantity must be whole numbers"}, 422)
    item = database.product(order["product_id"])
    if item is None or not 1 <= order["quantity"] <= 1000:
        return as_json({"error": "Unknown product or unreasonable quantity"}, 422)
    total = pricing.order_total(item["price"], order["quantity"])
    return as_json({"id": database.add_order(item["id"], order["quantity"], total), "total": total}, 201)


@api.route("/health")
def health(request):
    return as_json({"status": "ok"})
