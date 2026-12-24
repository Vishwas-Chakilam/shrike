"""Storage. Every query is a constant and every value is a parameter."""

import sqlite3
import threading

BOOKS = [("A Walk in the Hills", 210), ("Bread at Home", 144), ("Knots and Ropes", 96)]


class Books:
    def __init__(self):
        self._lock = threading.Lock()
        self._db = sqlite3.connect(":memory:", check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._db:
            self._db.execute("CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT NOT NULL, pages INTEGER NOT NULL)")
            self._db.executemany("INSERT INTO books (title, pages) VALUES (?, ?)", BOOKS)

    def search(self, text):
        with self._lock:
            rows = self._db.execute("SELECT * FROM books WHERE instr(lower(title), lower(?)) ORDER BY title", (text,))
            return [dict(row) for row in rows]

    def get(self, number):
        with self._lock:
            row = self._db.execute("SELECT * FROM books WHERE id = ?", (number,)).fetchone()
        return dict(row) if row else None

    def add(self, title, pages):
        with self._lock, self._db:
            number = self._db.execute("INSERT INTO books (title, pages) VALUES (?, ?)", (title, pages)).lastrowid
        return self.get(number)

    def close(self):
        self._db.close()
