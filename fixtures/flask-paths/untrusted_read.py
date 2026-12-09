"""Inert parser fixture only; never import or execute this function."""

from flask import request


def parser_example():
    name = request.args.get("name", "")
    path = "reports/" + name
    open(file=path, encoding="utf-8")
