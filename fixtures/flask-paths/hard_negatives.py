"""Inert source text and interactive input are not Flask path evidence."""


def parser_example():
    # open(request.args["name"])
    "open(request.args['name'])"
    open("reports/summary.txt")
    open(input())
