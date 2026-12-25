"""Validate generated SQL before it runs.

Default deny. The statement is parsed, every syntax node, table, column and function is
checked against an allowlist, a row limit is applied, and the SQL that runs is rendered
from the checked syntax tree. Text the parser did not understand therefore never reaches
ClickHouse. The database account enforces the same rules again with grants and limits.
"""

from dataclasses import dataclass
from itertools import pairwise
from typing import Any

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError
from sqlglot.tokenizer_core import TokenType
from sqlglot.tokens import Tokenizer

from app.ai.catalog import AGGREGATE_FUNCTIONS, ALLOWED_FUNCTIONS, DISTINCT_FUNCTIONS, Catalog

MAX_SQL_LENGTH = 8000
MAX_NODES = 2000
DIALECT = "clickhouse"

_ALLOWED_NODES: tuple[type[Any], ...] = (
    exp.Select, exp.SetOperation, exp.Subquery, exp.With, exp.CTE, exp.TableAlias,
    exp.From, exp.Join, exp.Table, exp.Where, exp.PreWhere, exp.Group, exp.Having, exp.Order,
    exp.Ordered, exp.Limit, exp.Offset, exp.Distinct, exp.Column, exp.Identifier, exp.Alias,
    exp.Literal, exp.Boolean, exp.Null, exp.Interval, exp.IntervalSpan, exp.Var, exp.DataType,
    exp.DataTypeParam, exp.Paren, exp.Tuple, exp.Binary, exp.Unary, exp.Predicate, exp.Func,
    exp.Window, exp.WindowSpec, exp.Star, exp.If, exp.Between, exp.In,
)  # fmt: skip
# Some of these inherit from an allowed base class, so they are refused explicitly.
_DENIED_NODES: tuple[type[Any], ...] = (
    exp.Lambda, exp.Placeholder, exp.Parameter, exp.SessionParameter, exp.Into, exp.Command,
    exp.Columns, exp.Explode, exp.Lateral, exp.Final, exp.TableSample, exp.Bracket, exp.Dot,
)  # fmt: skip
_ALLOWED_SELECT_ARGS = {
    "kind", "hint", "distinct", "expressions", "limit", "operation_modifiers", "from", "from_",
    "with", "with_", "joins", "where", "prewhere", "group", "having", "order", "offset",
}  # fmt: skip
_ALLOWED_TABLE_ARGS = {"this", "db", "alias", "joins"}
# Words that may be followed by "(" without being a function call.
_KEYWORDS_BEFORE_PAREN = {
    "and", "or", "not", "in", "as", "from", "join", "where", "having", "by", "on", "select",
    "distinct", "over", "when", "then", "else", "union", "all", "except", "intersect", "between",
    "with", "interval", "using", "any", "case", "like", "ilike", "is",
    "nullable", "decimal", "datetime64", "datetime", "lowcardinality",
}  # fmt: skip


class SqlRejectedError(Exception):
    """The query breaks a rule. The message is safe to show and to send back to the model."""


@dataclass(frozen=True)
class GuardedQuery:
    sql: str  # what runs
    display_sql: str  # the same statement, formatted
    tables: list[str]
    limit: int
    aggregate_only: bool  # no query level returns individual events
    names_entities: bool  # the result can name a person, computer, address or account


class SqlGuard:
    def __init__(self, catalog: Catalog, max_rows: int) -> None:
        self.catalog = catalog
        self.max_rows = max_rows

    def check(self, sql: str) -> GuardedQuery:
        tree = self._parse(sql)
        self._check_nodes(tree)
        cte_names = {cte.alias.lower() for cte in tree.find_all(exp.CTE)}
        tables = self._check_tables(tree, cte_names)
        self._check_columns(tree, tables)
        limit = self._apply_limit(tree)
        rendered = tree.sql(dialect=DIALECT, comments=False)
        self._check_functions(rendered)
        return GuardedQuery(
            sql=rendered,
            display_sql=tree.sql(dialect=DIALECT, comments=False, pretty=True),
            tables=sorted(tables),
            limit=limit,
            aggregate_only=self._aggregate_only(tree, cte_names),
            names_entities=self._names_entities(tree, tables),
        )

    def _parse(self, sql: str) -> exp.Expression:
        text = sql.strip()
        if not text:
            raise SqlRejectedError("The query is empty.")
        if len(text) > MAX_SQL_LENGTH:
            raise SqlRejectedError(f"The query is longer than {MAX_SQL_LENGTH} characters.")
        try:
            statements = [s for s in sqlglot.parse(text, read=DIALECT) if s is not None]
        except (SqlglotError, RecursionError) as exc:
            raise SqlRejectedError("The query could not be parsed as ClickHouse SQL.") from exc
        if len(statements) != 1:
            raise SqlRejectedError("Only one statement is allowed.")
        tree = statements[0]
        if not isinstance(tree, exp.Select | exp.SetOperation):
            raise SqlRejectedError("Only SELECT queries are allowed.")
        return tree

    def _check_nodes(self, tree: exp.Expression) -> None:
        for count, node in enumerate(tree.walk(), start=1):
            if count > MAX_NODES:
                raise SqlRejectedError("The query is too complex.")
            if isinstance(node, _DENIED_NODES) or not isinstance(node, _ALLOWED_NODES):
                raise SqlRejectedError(f"This SQL feature is not allowed: {node.key.upper()}.")
            if isinstance(node, exp.Star) and not isinstance(node.parent, exp.Count):
                raise SqlRejectedError("SELECT * is not allowed. Name the columns.")
            if isinstance(node, exp.Select | exp.SetOperation):
                used = {k for k, v in node.args.items() if v}
                allowed = _ALLOWED_SELECT_ARGS | {"this", "expression", "by_name", "side"}
                if extra := used - allowed:
                    raise SqlRejectedError(
                        f"These clauses are not allowed: {', '.join(sorted(extra)).upper()}."
                    )

    def _check_tables(self, tree: exp.Expression, cte_names: set[str]) -> set[str]:
        found: set[str] = set()
        for table in tree.find_all(exp.Table):
            if not isinstance(table.this, exp.Identifier):
                raise SqlRejectedError("Table functions are not allowed.")
            if extra := {k for k, v in table.args.items() if v} - _ALLOWED_TABLE_ARGS:
                raise SqlRejectedError(f"Not allowed on a table: {', '.join(sorted(extra))}.")
            name, database = table.name, table.db
            if not database and name.lower() in cte_names:
                continue
            if name not in self.catalog.tables or database not in ("", self.catalog.database):
                shown = f"{database}.{name}" if database else name
                raise SqlRejectedError(f"The table {shown} is not available.")
            table.set("db", exp.to_identifier(self.catalog.database))
            found.add(name)
        if not found:
            raise SqlRejectedError("The query must read one of the available tables.")
        return found

    def _check_columns(self, tree: exp.Expression, tables: set[str]) -> None:
        catalog_columns = {
            name: column
            for table in tables
            for name, column in self.catalog.tables[table].columns.items()
        }
        aliases = {a.alias for a in tree.find_all(exp.Alias) if a.alias}
        for alias in tree.find_all(exp.TableAlias):
            aliases.update(c.name for c in alias.args.get("columns") or [])
        identifiers = {n for n, c in catalog_columns.items() if c.kind == "identifier"}
        if clash := aliases & identifiers:
            raise SqlRejectedError(f"Do not reuse {sorted(clash)[0]} as an alias.")
        for column in tree.find_all(exp.Column):
            name = column.name
            if name in identifiers:
                self._check_identifier(column)
            elif name not in catalog_columns and name not in aliases:
                raise SqlRejectedError(f"The column {name} is not available.")

    def _names_entities(self, tree: exp.Expression, tables: set[str]) -> bool:
        entities = {
            name
            for table in tables
            for name, column in self.catalog.tables[table].columns.items()
            if column.kind == "entity"
        }
        return any(c.name in entities for c in tree.find_all(exp.Column))

    @staticmethod
    def _check_identifier(column: exp.Column) -> None:
        """People may be counted, never listed, filtered to or grouped by."""
        parent = column.parent
        if isinstance(parent, exp.NEQ) and any(
            isinstance(side, exp.Literal) and side.is_string and side.this == ""
            for side in (parent.this, parent.expression)
        ):
            return
        if isinstance(parent, exp.Distinct) and isinstance(parent.parent, exp.Count):
            return
        if isinstance(parent, exp.Func):
            name = parent.sql(dialect=DIALECT).split("(", 1)[0].strip().lower()
            if name in DISTINCT_FUNCTIONS:
                return
        raise SqlRejectedError(
            f"{column.name} can only be used in a distinct count, such as uniq({column.name})."
        )

    def _apply_limit(self, tree: exp.Expression) -> int:
        limit = tree.args.get("limit")
        wanted = self.max_rows
        if limit is not None:
            value = limit.expression if isinstance(limit, exp.Limit) else None
            if not isinstance(value, exp.Literal) or value.is_string or limit.expressions:
                raise SqlRejectedError("LIMIT must be a plain number.")
            try:
                wanted = int(value.this)
            except ValueError as exc:
                raise SqlRejectedError("LIMIT must be a plain number.") from exc
        applied = min(wanted, self.max_rows)
        tree.set("limit", exp.Limit(expression=exp.Literal.number(applied)))
        return applied

    @staticmethod
    def _check_functions(sql: str) -> None:
        """Check names in the final text, so parser aliases cannot hide a function."""
        tokens = Tokenizer(dialect=DIALECT).tokenize(sql)
        for token, following in pairwise(tokens):
            if following.token_type != TokenType.L_PAREN or token.token_type in (
                TokenType.STRING,
                TokenType.NUMBER,
            ):
                continue
            word = token.text.strip('`"').lower()
            if not (word[:1].isalpha() or word[:1] == "_"):
                continue
            quoted = token.token_type == TokenType.IDENTIFIER
            if word in ALLOWED_FUNCTIONS or (word in _KEYWORDS_BEFORE_PAREN and not quoted):
                continue
            raise SqlRejectedError(f"The function {token.text} is not allowed.")

    @staticmethod
    def _aggregate_only(tree: exp.Expression, cte_names: set[str]) -> bool:
        """True when every SELECT that reads a real table aggregates it."""
        for select in tree.find_all(exp.Select):
            sources = [select.args.get("from_") or select.args.get("from")]
            sources += select.args.get("joins") or []
            reads_table = any(
                isinstance(source.this, exp.Table)
                and not (not source.this.db and source.this.name.lower() in cte_names)
                for source in sources
                if source is not None
            )
            if not reads_table:
                continue
            if select.args.get("group"):
                continue
            has_aggregate = any(
                token.text.lower() in AGGREGATE_FUNCTIONS
                for projection in select.expressions
                for token in Tokenizer(dialect=DIALECT).tokenize(projection.sql(dialect=DIALECT))
            )
            if not has_aggregate:
                return False
        return True
