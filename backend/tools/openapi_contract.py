"""The contract of the API, made from the running routes.

    python -m tools.openapi_contract               writes docs/api from the code
    python -m tools.openapi_contract --check       fails when docs/api is not what the code says,
                                                   or when something broke that nobody allowed

The contract of the release before stays in docs/api as a baseline. A change that could break a
client has to be named in docs/api/allowed-breaks.yml, with the reason and the release in which the
old form ends.
"""

import json
import sys
from pathlib import Path
from typing import Any

import yaml

from app import __version__
from app.core.config import REPO_ROOT, Settings

FOLDER = REPO_ROOT / "docs" / "api"
BASELINE = FOLDER / "baseline-0.6.0.json"
METHODS = ("get", "post", "put", "patch", "delete")
_KEEP = ("type", "format", "enum", "const", "items", "properties", "required", "anyOf", "allOf", "$ref", "additionalProperties", "minimum", "maximum", "minLength", "maxLength", "pattern", "default",
         "description", "title", "discriminator", "exclusiveMinimum", "exclusiveMaximum", "minItems", "maxItems", "oneOf", "mapping", "propertyName")  # fmt: skip


def contract() -> dict[str, Any]:
    """Without addresses, secrets or examples of a real installation."""
    from app.main import create_app

    made = create_app(
        Settings(
            app_env="development",
            jwt_secret="only-to-write-the-contract-down-000000",  # noqa: S106
            clickhouse_password="x",  # noqa: S106
        )
    ).openapi()  # type: ignore[arg-type]
    made["info"] = {"title": "OriSOC API", "version": __version__, "description": "Version 1 of the API. Every path begins with /api/v1. Sign in for a token, or use an API token.",
                    "license": {"name": "Apache-2.0", "identifier": "Apache-2.0"}}  # fmt: skip
    made["servers"] = [
        {"url": "https://orisoc.example.com", "description": "The address of your installation"}
    ]
    made.setdefault("components", {})["securitySchemes"] = {
        "bearer": {
            "type": "http",
            "scheme": "bearer",
            "description": "An access token or an API token (orik_…)",
        }
    }
    made["security"] = [{"bearer": []}]
    for path, item in made["paths"].items():
        for method in METHODS:
            if (operation := item.get(method)) is not None:
                operation["operationId"] = (
                    f"{method}_{path.removeprefix('/api/v1/')}".replace("/", "_")
                    .replace("{", "")
                    .replace("}", "")
                    .replace("-", "_")
                    .replace(".", "_")
                )
                operation.setdefault("responses", {}).setdefault(
                    "default",
                    {
                        "description": "An error",
                        "content": {
                            "application/json": {"schema": {"$ref": "#/components/schemas/Error"}}
                        },
                    },
                )
                for answer in operation["responses"].values():
                    answer.setdefault("description", "Answer")
    made["components"].setdefault("schemas", {})["Error"] = {
        "type": "object", "required": ["error"], "properties": {"error": {"type": "object", "required": ["code", "message", "request_id"], "properties": {
            "code": {"type": "string", "description": "A word that stays the same"}, "message": {"type": "string", "description": "A sentence for people"},
            "request_id": {"type": "string", "description": "Also in the header X-Request-ID and in the audit log"}, "details": {"type": "object"}}}}}  # fmt: skip
    return json.loads(json.dumps(made, sort_keys=True))  # type: ignore[no-any-return]


# --- comparison --------------------------------------------------------------------------------------


def _resolve(schema: Any, doc: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    while isinstance(schema, dict) and "$ref" in schema and depth < 20:
        schema, depth = (
            doc["components"]["schemas"].get(schema["$ref"].rpartition("/")[2], {}),
            depth + 1,
        )
    return schema if isinstance(schema, dict) else {}


def _fields(
    schema: Any, doc: dict[str, Any], before: str = "", depth: int = 0
) -> dict[str, tuple[bool, str]]:
    """Every field of an object with whether it is required and its type, three levels deep."""
    found: dict[str, tuple[bool, str]] = {}
    schema = _resolve(schema, doc)
    if depth > 3:
        return found
    if schema.get("type") == "array":
        return _fields(schema.get("items"), doc, f"{before}[]", depth + 1)
    for option in schema.get("anyOf", []):
        if _resolve(option, doc).get("type") != "null":
            found |= _fields(option, doc, before, depth + 1)
    for name, part in (schema.get("properties") or {}).items():
        inner = _resolve(part, doc)
        kinds = sorted(
            {str(_resolve(o, doc).get("type", "object")) for o in inner.get("anyOf", [inner])}
        )
        found[f"{before}.{name}"] = (name in schema.get("required", []), "|".join(kinds))
        found |= _fields(part, doc, f"{before}.{name}", depth + 1)
    return found


def _body(operation: dict[str, Any]) -> Any:
    return next(iter((operation.get("requestBody") or {}).get("content", {}).values()), {}).get(
        "schema"
    )


def _answer(operation: dict[str, Any]) -> Any:
    good = next(
        (v for k, v in sorted(operation.get("responses", {}).items()) if k.startswith("2")), {}
    )
    return next(iter(good.get("content", {}).values()), {}).get("schema")


def compare(old: dict[str, Any], new: dict[str, Any]) -> dict[str, list[str]]:
    """What is new, and what could break a program that was written for the version before."""
    added: list[str] = []
    breaks: list[str] = []
    for path in sorted({*old["paths"], *new["paths"]}):
        for method in METHODS:
            a, b = old["paths"].get(path, {}).get(method), new["paths"].get(path, {}).get(method)
            name = f"{method.upper()} {path}"
            if a is None and b is not None:
                added.append(name)
            elif a is not None and b is None:
                breaks.append(f"{name}: it is gone")
            elif a is not None and b is not None:
                before = {(p["name"], p["in"]): p for p in a.get("parameters", [])}
                for p in b.get("parameters", []):
                    was = before.pop((p["name"], p["in"]), None)
                    if p.get("required") and not (was or {}).get("required"):
                        breaks.append(f"{name}: the parameter {p['name']} is needed now")
                breaks += [f"{name}: the parameter {n} is gone" for n, _ in before]
                sent, sends = _fields(_body(a), old), _fields(_body(b), new)
                breaks += [
                    f"{name}: {f} is needed in the question now"
                    for f, (need, _) in sends.items()
                    if need and not sent.get(f, (False, ""))[0] and (f in sent or f.count(".") == 1)
                ]
                breaks += [f"{name}: {f} is not taken any more" for f in sent if f not in sends]
                got, gets = _fields(_answer(a), old), _fields(_answer(b), new)
                breaks += [f"{name}: {f} is gone from the answer" for f in got if f not in gets]
                breaks += [
                    f"{name}: {f} was {t} and is {gets[f][1]}"
                    for f, (_, t) in got.items()
                    if f in gets and not set(t.split("|")) & set(gets[f][1].split("|"))
                ]
                added += [
                    f"{name}: {f} in the question"
                    for f in sends
                    if f not in sent and f.count(".") == 1
                ]
                added += [
                    f"{name}: {f} in the answer" for f in gets if f not in got and f.count(".") == 1
                ]
    return {"added": added, "breaks": breaks}


def report(old: dict[str, Any], new: dict[str, Any], allowed: dict[str, str]) -> str:
    found = compare(old, new)
    count = sum(m in item for item in new["paths"].values() for m in METHODS)
    lines = [f"# API: {old['info']['version']} and {new['info']['version']}", "", "Made by `python -m tools.openapi_contract` from the routes of both versions. CI fails when it is not up to date.", "",
             f"Version {new['info']['version']} has {count} operations on {len(new['paths'])} paths. {len([a for a in found['added'] if ':' not in a])} operations are new. {len(found['breaks'])} changes could break a program.", "",
             "## What could break a program", ""]  # fmt: skip
    lines += [f"- {b}. {allowed.get(b, '**Nobody allowed this.**')}" for b in found["breaks"]] or [
        "Nothing."
    ]
    lines += (
        ["", "## New operations", ""]
        + [f"- `{a}`" for a in found["added"] if ":" not in a]
        + ["", "## New fields", ""]
    )
    lines += [f"- {a}" for a in found["added"] if ":" in a] or ["None."]
    return "\n".join(lines) + "\n"


# --- a collection for API programs ------------------------------------------------------------------------


def _example(schema: Any, doc: dict[str, Any], depth: int = 0) -> Any:
    schema = _resolve(schema, doc)
    if depth > 4:
        return None
    if "default" in schema and schema["default"] is not None:
        return schema["default"]
    options = [
        o
        for o in [*schema.get("anyOf", []), *schema.get("oneOf", [])]
        if _resolve(o, doc).get("type") != "null"
    ]
    if options:
        return _example(options[0], doc, depth)
    if "enum" in schema:
        return schema["enum"][0]
    if "const" in schema:
        return schema["const"]
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {
            k: _example(v, doc, depth + 1)
            for k, v in (schema.get("properties") or {}).items()
            if k in schema.get("required", [])
        }
    if kind == "array":
        return [_example(schema.get("items"), doc, depth + 1)] if schema.get("minItems") else []
    return {"integer": schema.get("minimum", 1), "number": 1, "boolean": False}.get(
        str(kind),
        {
            "date-time": "2027-01-01T00:00:00Z",
            "uuid": "00000000-0000-0000-0000-000000000000",
            "date": "2027-01-01",
        }.get(schema.get("format", ""), "text"),
    )


def collection(doc: dict[str, Any]) -> dict[str, Any]:
    """In the form v2.1 that Postman, Insomnia, Bruno and Hoppscotch read."""
    folders: dict[str, list[Any]] = {}
    for path, item in doc["paths"].items():
        for method in METHODS:
            if (o := item.get(method)) is None:
                continue
            clean = path
            for part in [p for p in path.split("/") if p.startswith("{")]:
                clean = clean.replace(part, f":{part.strip('{}').split('}')[0]}", 1)
            request: dict[str, Any] = {"method": method.upper(), "description": o.get("description", ""), "header": [], "url": {
                "raw": "{{base_url}}" + clean, "host": ["{{base_url}}"], "path": clean.strip("/").split("/"),
                "query": [{"key": p["name"], "value": "", "disabled": not p.get("required")} for p in o.get("parameters", []) if p["in"] == "query"]}}  # fmt: skip
            schema = _body(o)
            if schema and "application/json" in o["requestBody"]["content"]:
                request["header"].append({"key": "Content-Type", "value": "application/json"})
                request["body"] = {
                    "mode": "raw",
                    "raw": json.dumps(_example(schema, doc), indent=2),
                    "options": {"raw": {"language": "json"}},
                }
            folders.setdefault((o.get("tags") or ["other"])[0], []).append(
                {"name": o.get("summary") or path, "request": request}
            )
    return {"info": {"name": f"OriSOC API {doc['info']['version']}", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
                     "description": "Set base_url and token. The token never belongs into a shared file."},
            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]},
            "variable": [{"key": "base_url", "value": "https://orisoc.example.com"}, {"key": "token", "value": ""}],
            "item": [{"name": name, "item": items} for name, items in sorted(folders.items())]}  # fmt: skip


def files() -> tuple[dict[Path, str], list[str]]:
    new = contract()
    old = json.loads(BASELINE.read_text())
    allowed = {
        a["change"]: f"Allowed: {a['why']}"
        for a in yaml.safe_load((FOLDER / "allowed-breaks.yml").read_text()) or []
    }
    breaks = compare(old, new)["breaks"]
    return {
        FOLDER / "openapi.json": json.dumps(new, indent=1, ensure_ascii=False) + "\n",
        FOLDER / "openapi.yaml": yaml.safe_dump(
            new, sort_keys=False, allow_unicode=True, width=120
        ),
        FOLDER / "COMPATIBILITY.md": report(old, new, allowed),
        FOLDER / "orisoc.collection.json": json.dumps(collection(new), indent=1, ensure_ascii=False)
        + "\n",
    }, [b for b in breaks if b not in allowed]


def main(argv: list[str]) -> int:
    if argv == ["--baseline"]:
        FOLDER.mkdir(parents=True, exist_ok=True)
        print(json.dumps(contract()))
        return 0
    made, broken = files()
    wrong = [p for p, text in made.items() if not p.exists() or p.read_text() != text]
    for name in broken:
        print(f"could break a program: {name}", file=sys.stderr)
    if argv == ["--check"]:
        for path in wrong:
            print(
                f"{path.relative_to(REPO_ROOT)} is not what the code says. Run python -m tools.openapi_contract.",
                file=sys.stderr,
            )
        return 1 if wrong or broken else 0
    for path in wrong:
        path.write_text(made[path])
        print(f"wrote {path.relative_to(REPO_ROOT)}")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
