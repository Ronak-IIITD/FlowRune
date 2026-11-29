"""Fixed server-owned choices; branching is deliberately outside the flow model."""

from flask import request


def parser_example():
    selected = request.args.get("report", "")
    if selected == "summary":
        path = "reports/summary.txt"
    else:
        path = "reports/index.txt"
    open(path)
