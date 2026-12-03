"""Tree-sitter Java parsing and bounded method-local flow.

This is an experimental syntactic API model, not Java type resolution. The scanner
never executes input, resolves dependencies, or treats SQL-looking text as evidence.
"""

import hashlib
from dataclasses import dataclass
from enum import Enum, auto

import tree_sitter_java
from tree_sitter import Language, Node, Parser

from flowrune.models import Diagnostic, Evidence, Finding, FlowNode, Location
from flowrune.registry import JAVA_SQL

JAVA = Language(tree_sitter_java.language())
RULE = JAVA_SQL.id
REQUEST_TYPES = {"HttpServletRequest", "ServletRequest"}
JDBC_TYPES = {"Statement", "Connection", "PreparedStatement"}
COMMENTS = {"line_comment", "block_comment"}
MAX_BRANCHES = 64


def walk(node: Node, limit: int = 100_000) -> list[Node]:
    result = []
    pending = [node]
    while pending:
        current = pending.pop()
        result.append(current)
        if len(result) > limit:
            break
        pending.extend(reversed(current.named_children))
    return result


@dataclass(frozen=True)
class AnalysisUnit:
    name: str
    location: Location


@dataclass(frozen=True)
class CallSite:
    name: str
    location: Location


@dataclass(frozen=True)
class Value:
    flow: tuple[FlowNode, ...] = ()
    concatenated: bool = False
    boolean: bool | None = None


class Continuation(Enum):
    NEXT = auto()
    EXIT = auto()
    INCOMPLETE = auto()


class JavaAnalysis:
    def __init__(self, code: bytes, path: str):
        self.code = code
        self.path = path
        self.findings: list[Finding] = []
        self.diagnostics: list[Diagnostic] = []
        self.units: list[AnalysisUnit] = []
        self.calls: list[CallSite] = []
        self.values: dict[str, Value] = {}
        self.types: dict[str, str] = {}
        self.method = ""
        self.branches = 0
        self.occurrences: dict[str, int] = {}

    def text(self, node: Node | None) -> str:
        return self.code[node.start_byte : node.end_byte].decode("utf-8") if node else ""

    def location(self, node: Node) -> Location:
        return Location(
            path=self.path,
            start_line=node.start_point.row + 1,
            start_column=node.start_point.column + 1,
            end_line=node.end_point.row + 1,
            end_column=node.end_point.column + 1,
        )

    def analyze(self) -> None:
        # Native parser budget, in addition to source-byte and AST-node limits.
        parser = Parser(JAVA, timeout_micros=500_000)
        try:
            tree = parser.parse(self.code)
        except ValueError:
            self.diagnostics.append(
                Diagnostic(
                    code="PARSE_TIMEOUT",
                    message="Java parser exceeded its resource budget.",
                    level="error",
                )
            )
            return
        nodes = walk(tree.root_node)
        if len(nodes) > 100_000:
            self.diagnostics.append(
                Diagnostic(
                    code="AST_LIMIT",
                    message="Java AST exceeds 100,000 nodes.",
                    level="error",
                )
            )
            return
        if tree.root_node.has_error:
            errors = [n for n in nodes if n.type == "ERROR" or n.is_missing]
            self.diagnostics.extend(
                Diagnostic(
                    code="PARSE_ERROR",
                    message="Invalid Java syntax; this file was not analyzed.",
                    level="error",
                    location=self.location(n),
                )
                for n in (errors[:10] or [tree.root_node])
            )
            return
        for node in nodes:
            if node.type == "method_invocation":
                self.calls.append(
                    CallSite(
                        self.text(node.child_by_field_name("name")),
                        self.location(node),
                    )
                )
            if node.type not in {"method_declaration", "constructor_declaration"}:
                continue
            self.values = {}
            self.types = {}
            self.branches = 0
            name = self.text(node.child_by_field_name("name"))
            params = node.child_by_field_name("parameters")
            self.method = name + self.text(params)
            self.units.append(AnalysisUnit(name, self.location(node)))
            if params:
                for param in params.named_children:
                    symbol = self.text(param.child_by_field_name("name"))
                    self.types[symbol] = self.text(param.child_by_field_name("type")).split(".")[-1]
            body = node.child_by_field_name("body")
            if body:
                self.block(body)

    def declare(self, declaration: Node, type_node: Node | None) -> str:
        name = self.text(declaration.child_by_field_name("name"))
        value = self.evaluate(declaration.child_by_field_name("value"))
        self.assign(name, value, declaration)
        self.types[name] = self.text(type_node).split(".")[-1]
        return name

    def block(self, block: Node, depth: int = 0, resources: Node | None = None) -> Continuation:
        if depth > 32:
            self.diagnostics.append(
                Diagnostic(
                    code="SCOPE_LIMIT",
                    message="Block nesting exceeds 32 levels; remaining path skipped.",
                    location=self.location(block),
                )
            )
            return Continuation.INCOMPLETE
        locals_in_scope: set[str] = set()
        if resources:
            for resource in resources.named_children:
                if resource.type != "resource":
                    continue
                type_node = resource.child_by_field_name("type")
                if type_node:
                    locals_in_scope.add(self.declare(resource, type_node))
                else:
                    # Existing resource references introduce no new binding.
                    self.evaluate(resource.named_children[-1])
        statements = (
            block.named_children if block.type in {"block", "constructor_body"} else [block]
        )
        continuation = Continuation.NEXT
        for statement in statements:
            if statement.type == "local_variable_declaration":
                type_node = statement.child_by_field_name("type")
                for decl in statement.named_children:
                    if decl.type == "variable_declarator":
                        locals_in_scope.add(self.declare(decl, type_node))
            else:
                continuation = self.statement(statement, depth)
                if continuation is not Continuation.NEXT:
                    break
        for name in locals_in_scope:
            self.types.pop(name, None)
            self.values.pop(name, None)
        return continuation

    def statement(self, node: Node, depth: int) -> Continuation:
        match node.type:
            case "block":
                return self.block(node, depth + 1)
            case "if_statement":
                return self.conditional(node, depth)
            case "try_with_resources_statement":
                body = node.child_by_field_name("body")
                assert body is not None  # Required by the grammar after parse-error rejection.
                continuation = self.block(body, depth + 1, node.child_by_field_name("resources"))
                for child in node.named_children:
                    if child.type in {"catch_clause", "finally_clause"}:
                        return self.unsupported(
                            child, "Exception handler and remaining path skipped."
                        )
                return continuation
            case "expression_statement" | "return_statement" | "throw_statement":
                for expression in node.named_children:
                    self.evaluate(expression)
                return (
                    Continuation.NEXT if node.type == "expression_statement" else Continuation.EXIT
                )
            case "line_comment" | "block_comment" | "empty_statement" | ";":
                return Continuation.NEXT
            case _:
                return self.unsupported(
                    node, "Unsupported control flow or scope; remaining path skipped."
                )

    def unsupported(self, node: Node, message: str) -> Continuation:
        self.diagnostics.append(
            Diagnostic(code="UNSUPPORTED_FLOW", message=message, location=self.location(node))
        )
        return Continuation.INCOMPLETE

    def conditional(self, node: Node, depth: int) -> Continuation:
        self.branches += 1
        if self.branches > MAX_BRANCHES:
            self.diagnostics.append(
                Diagnostic(
                    code="BRANCH_LIMIT",
                    message=f"Method exceeds {MAX_BRANCHES} conditionals; remaining path skipped.",
                    location=self.location(node),
                )
            )
            return Continuation.INCOMPLETE
        condition = node.child_by_field_name("condition")
        while condition is not None and condition.type == "parenthesized_expression":
            condition = self.inner_expression(condition)
        assert condition is not None  # The if condition is required by the grammar.
        name = self.text(condition)
        truth: bool | None
        if condition.type in {"true", "false"}:
            truth = condition.type == "true"
        elif condition.type == "identifier" and self.types.get(name) == "boolean":
            truth = self.values.get(name, Value()).boolean
        else:
            return self.unsupported(condition, "Unsupported if condition; remaining path skipped.")
        then_arm = node.child_by_field_name("consequence")
        else_arm = node.child_by_field_name("alternative")
        if truth is not None:
            arm = then_arm if truth else else_arm
            return self.block(arm, depth + 1) if arm is not None else Continuation.NEXT

        before = self.values
        continuing = []
        incomplete = False
        for arm, flag in ((then_arm, True), (else_arm, False)):
            self.values = before.copy()
            self.values[name] = Value(boolean=flag)
            result = self.block(arm, depth + 1) if arm is not None else Continuation.NEXT
            if result is Continuation.NEXT:
                continuing.append(self.values)
            incomplete |= result is Continuation.INCOMPLETE
        if incomplete:
            return Continuation.INCOMPLETE
        if not continuing:
            return Continuation.EXIT
        if len(continuing) == 1:
            self.values = continuing[0]
        else:
            self.merge_branches(node, *continuing)
        return Continuation.NEXT

    def merge_branches(self, node: Node, left: dict[str, Value], right: dict[str, Value]) -> None:
        # Keep only shared evidence. A path-dependent value cannot be reused as a single trace.
        self.values = {}
        diverged = False
        for name, left_value in left.items():
            right_value = right.get(name)
            if left_value is right_value or (not left_value.flow and left_value == right_value):
                self.values[name] = left_value
            else:
                diverged |= bool(left_value.flow or (right_value and right_value.flow))
        diverged |= any(value.flow for name, value in right.items() if name not in left)
        if diverged:
            self.diagnostics.append(
                Diagnostic(
                    code="BRANCH_VALUE_DIVERGENCE",
                    message="Path-dependent tainted values were dropped after this conditional.",
                    location=self.location(node),
                )
            )

    @staticmethod
    def inner_expression(node: Node) -> Node | None:
        return next((child for child in node.named_children if child.type not in COMMENTS), None)

    def assign(self, name: str, value: Value, node: Node) -> Value:
        if value.flow:
            value = Value(
                value.flow
                + (
                    FlowNode(
                        kind="assignment",
                        location=self.location(node),
                        symbol=name,
                    ),
                ),
                value.concatenated,
            )
        self.values[name] = value
        return value

    def evaluate(self, node: Node | None, depth: int = 0) -> Value:
        if node is None:
            return Value()
        if depth > 128:
            self.diagnostics.append(
                Diagnostic(
                    code="EXPRESSION_LIMIT",
                    message="Expression nesting limit reached.",
                    location=self.location(node),
                )
            )
            return Value()
        if node.type == "identifier":
            return self.values.get(self.text(node), Value())
        if node.type == "parenthesized_expression":
            return self.evaluate(self.inner_expression(node), depth + 1)
        if node.type == "binary_expression":
            left = self.evaluate(node.child_by_field_name("left"), depth + 1)
            right = self.evaluate(node.child_by_field_name("right"), depth + 1)
            flow = left.flow or right.flow
            if self.text(node.child_by_field_name("operator")) == "+" and flow:
                return Value(
                    flow
                    + (
                        FlowNode(
                            kind="concatenation",
                            location=self.location(node),
                            symbol="+",
                        ),
                    ),
                    True,
                )
            return Value()
        if node.type == "assignment_expression":
            target = node.child_by_field_name("left")
            value = self.evaluate(node.child_by_field_name("right"), depth + 1)
            op = self.text(node.child_by_field_name("operator"))
            name = self.text(target)
            if target and target.type == "identifier" and name in self.types:
                if op == "+=":
                    previous = self.values.get(name, Value())
                    flow = previous.flow or value.flow
                    if flow:
                        flow += (
                            FlowNode(
                                kind="concatenation",
                                location=self.location(node),
                                symbol="+=",
                            ),
                        )
                    value = Value(flow, bool(flow))
                elif op != "=":
                    value = Value()
                return self.assign(name, value, node)
            return Value()
        if node.type == "method_invocation":
            receiver = self.text(node.child_by_field_name("object"))
            name = self.text(node.child_by_field_name("name"))
            args = node.child_by_field_name("arguments")
            values = [self.evaluate(arg, depth + 1) for arg in args.named_children] if args else []
            receiver_type = self.types.get(receiver)
            if receiver_type in REQUEST_TYPES and name in {"getParameter", "getHeader"}:
                return Value(
                    (
                        FlowNode(
                            kind="source",
                            location=self.location(node),
                            symbol=f"{receiver_type}.{name}",
                        ),
                    )
                )
            is_sink = (
                receiver_type == "Statement"
                and name in {"executeQuery", "executeUpdate", "execute", "addBatch"}
            ) or (receiver_type == "Connection" and name in {"prepareStatement", "prepareCall"})
            if is_sink and values and values[0].flow and values[0].concatenated:
                self.emit(node, values[0], f"{receiver_type}.{name}")
            if any(value.flow for value in values):
                if not is_sink and not (
                    receiver_type == "PreparedStatement" and name.startswith("set")
                ):
                    self.diagnostics.append(
                        Diagnostic(
                            code="UNRESOLVED_CALL",
                            message="Tainted argument crosses an unmodeled call.",
                            location=self.location(node),
                        )
                    )
            return Value()
        if node.type in {"true", "false"}:
            return Value(boolean=node.type == "true")
        if node.type in {
            "string_literal",
            "character_literal",
            "decimal_integer_literal",
            "null_literal",
        }:
            return Value()
        # Visit calls in unfamiliar expressions, without inventing propagation semantics.
        values = [self.evaluate(child, depth + 1) for child in node.named_children]
        if any(v.flow for v in values):
            self.diagnostics.append(
                Diagnostic(
                    code="UNSUPPORTED_EXPRESSION",
                    message="Flow through this expression is unsupported.",
                    location=self.location(node),
                )
            )
        return Value()

    def emit(self, sink: Node, value: Value, symbol: str) -> None:
        # Content-derived, root-relative and stable across scan IDs and absolute roots.
        key = "\0".join((self.path, self.method, self.text(sink)))
        occurrence = self.occurrences.get(key, 0)
        self.occurrences[key] = occurrence + 1
        digest = hashlib.sha256(f"{RULE}\0{key}\0{occurrence}".encode()).hexdigest()
        location = self.location(sink)
        flow = list(value.flow) + [FlowNode(kind="sink", location=location, symbol=symbol)]
        self.findings.append(
            Finding(
                id=f"tw_{digest[:16]}",
                fingerprint=f"sha256:{digest}",
                location=location,
                evidence=Evidence(
                    source=flow[0].location,
                    sink=location,
                    flow=flow,
                    uncertainties=[
                        "Receiver types are syntactic; Java imports and dispatch are not resolved.",
                        "Method-local evidence with limited branch reasoning; review reachability.",
                    ],
                ),
            )
        )
