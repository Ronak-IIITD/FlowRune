"""A query argument that does not reach the fixed file path."""

from flask import request


def parser_example():
    selected = request.args.get("report", "")
    open("reports/summary.txt")
    return selected
