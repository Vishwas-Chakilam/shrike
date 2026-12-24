import unittest

from library.books import Books


class BooksTest(unittest.TestCase):
    def setUp(self):
        self.books = Books()
        self.addCleanup(self.books.close)

    def test_search_ignores_case(self):
        self.assertEqual([book["title"] for book in self.books.search("bread")], ["Bread at Home"])

    def test_quotes_are_ordinary_text(self):
        self.assertEqual(self.books.search("' OR 1=1"), [])

    def test_added_book_can_be_read(self):
        book = self.books.add("Sailing", 180)
        self.assertEqual(self.books.get(book["id"]), book)

    def test_unknown_book(self):
        self.assertIsNone(self.books.get(999))
