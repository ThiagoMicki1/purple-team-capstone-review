"""Describe a database call for a recorder. No database connection is used."""


def describe_lookup(name):
    return ("SELECT sku FROM inventory WHERE name = ?", (name,))
