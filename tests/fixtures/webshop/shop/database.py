import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path

PATH = Path(tempfile.gettempdir()) / "webshop.db"
PRODUCTS = [(1, "Green tea", 650), (2, "Black tea", 590), (3, "Espresso beans", 1250), (4, "Filter coffee", 990)]
CUSTOMERS = [(1, "Test Customer One", "Sampletown"), (2, "Test Customer Two", "Exampleville")]


@contextmanager
def connect():
    connection = sqlite3.connect(PATH)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def create():
    PATH.unlink(missing_ok=True)
    with connect() as db:
        db.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price INTEGER)")
        db.execute("CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, city TEXT)")
        db.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, product_id INTEGER, quantity INTEGER, total INTEGER)")
        db.executemany("INSERT INTO products VALUES (?, ?, ?)", PRODUCTS)
        db.executemany("INSERT INTO customers VALUES (?, ?, ?)", CUSTOMERS)


def search(text):
    with connect() as db:
        return db.execute("SELECT * FROM products WHERE name LIKE ? ORDER BY name", (f"%{text}%",)).fetchall()


def product(number):
    with connect() as db:
        return db.execute("SELECT * FROM products WHERE id = ?", (number,)).fetchone()


def add_order(product_id, quantity, total):
    with connect() as db:
        return db.execute("INSERT INTO orders (product_id, quantity, total) VALUES (?, ?, ?)",
                          (product_id, quantity, total)).lastrowid


def orders():
    with connect() as db:
        return db.execute("SELECT * FROM orders ORDER BY id").fetchall()
