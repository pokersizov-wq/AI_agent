from decimal import Decimal


def calculate_discount(customer, subtotal):
    tier = customer.profile["tier"].lower()
    if tier == "vip":
        return subtotal * Decimal("0.20")
    if tier == "standard":
        return subtotal * Decimal("0.05")
    return Decimal("0.00")
