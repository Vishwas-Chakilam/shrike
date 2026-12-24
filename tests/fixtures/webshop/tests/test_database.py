import unittest

from shop import database


class DatabaseTest(unittest.TestCase):
    def setUp(self):
        database.create()

    def test_search_finds_part_of_a_name(self):
        self.assertEqual([row["name"] for row in database.search("tea")], ["Black tea", "Green tea"])

    def test_search_treats_quotes_as_text(self):
        self.assertEqual(database.search("'"), [])

    def test_order_is_stored(self):
        number = database.add_order(1, 2, 1795)
        self.assertEqual([row["id"] for row in database.orders()], [number])
