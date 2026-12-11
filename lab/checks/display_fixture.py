"""Describe text output for a recorder. No browser or renderer is used."""

from html import escape


def describe_text(message):
    return ("html-text", escape(message, quote=False))
