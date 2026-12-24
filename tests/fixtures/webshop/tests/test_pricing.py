import unittest

from shop import pricing


class PricingTest(unittest.TestCase):
    def test_small_order_pays_shipping(self):
        self.assertEqual(pricing.order_total(1000, 1), 1495)

    def test_large_order_ships_free(self):
        self.assertEqual(pricing.order_total(3000, 2), 6000)

    def test_order_of_exactly_fifty_ships_free(self):
        self.assertEqual(pricing.order_total(2500, 2), 5000)

    def test_quantity_must_be_positive(self):
        with self.assertRaises(ValueError):
            pricing.order_total(1000, 0)
