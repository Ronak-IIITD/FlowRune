"""A query argument that does not reach the fixed file path."""

from flask import request


def parser_example():
    selected = request.args.get("report", "")
    open(file="reports/summary.txt", encoding="utf-8")
    return selected
