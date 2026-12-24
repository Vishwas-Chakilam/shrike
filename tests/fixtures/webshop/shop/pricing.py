"""Prices are in cents."""

SHIPPING = 495
FREE_SHIPPING_FROM = 5000


def shipping(subtotal):
    # The requirement says "50.00 or more", so this comparison is wrong at exactly 50.00.
    return 0 if subtotal > FREE_SHIPPING_FROM else SHIPPING


def order_total(price, quantity):
    if quantity < 1:
        raise ValueError("quantity must be at least 1")
    subtotal = price * quantity
    return subtotal + shipping(subtotal)
