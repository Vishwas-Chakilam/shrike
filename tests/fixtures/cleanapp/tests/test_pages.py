import unittest

from library import pages


class PagesTest(unittest.TestCase):
    def test_titles_are_escaped(self):
        html = pages.books([{"title": "<b>bold</b>", "pages": 3}], "")
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", html)
        self.assertNotIn("<b>", html)

    def test_empty_result_is_explained(self):
        self.assertIn("No book matches", pages.books([], "x"))
