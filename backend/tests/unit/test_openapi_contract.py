"""The contract of the API: up to date, compatible, without secrets, and able to notice a break."""

import copy
import json

import pytest

from tools.openapi_contract import FOLDER, collection, compare, contract, files

NEW = contract()


def test_the_files_are_what_the_code_says() -> None:
    made, broken = files()
    assert broken == []
    assert [p.name for p, text in made.items() if not p.exists() or p.read_text() != text] == [], (
        "run python -m tools.openapi_contract"
    )


def test_nothing_of_an_installation_is_in_it() -> None:
    text = json.dumps(NEW)
    for word in (
        "localhost",
        "127.0.0.1",
        "test-only-password",
        "only-to-write",
        "orisoc-demo-password",
    ):
        assert word not in text
    assert all(
        o["operationId"] for i in NEW["paths"].values() for o in i.values() if isinstance(o, dict)
    )
    names = [
        o["operationId"]
        for i in NEW["paths"].values()
        for m, o in i.items()
        if m in ("get", "post", "put", "patch", "delete")
    ]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("what", ["path", "answer", "needed", "type", "parameter"])
def test_a_break_is_noticed(what: str) -> None:
    old = {"info": {"version": "1"}, "components": {"schemas": {}}, "paths": {"/a": {"post": {
        "parameters": [{"name": "q", "in": "query"}],
        "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"x": {"type": "string"}, "y": {"type": "string"}}, "required": ["x"]}}}},
        "responses": {"200": {"content": {"application/json": {"schema": {"type": "object", "properties": {"id": {"type": "string"}, "n": {"type": "integer"}}}}}}}}}}}  # fmt: skip
    new = copy.deepcopy(old)
    assert compare(old, new) == {"added": [], "breaks": []}
    post = new["paths"]["/a"]["post"]  # type: ignore[index]
    if what == "path":
        new["paths"] = {"/b": new["paths"]["/a"]}  # type: ignore[index]
    elif what == "answer":
        del post["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["n"]
    elif what == "needed":
        post["requestBody"]["content"]["application/json"]["schema"]["required"].append("y")
    elif what == "type":
        post["responses"]["200"]["content"]["application/json"]["schema"]["properties"]["n"][
            "type"
        ] = "string"
    else:
        post["parameters"] = []
    assert len(compare(old, new)["breaks"]) == 1


def test_the_collection_has_every_operation_and_no_token() -> None:
    made = collection(NEW)
    count = sum(len(f["item"]) for f in made["item"])
    assert count == sum(
        m in ("get", "post", "put", "patch", "delete") for i in NEW["paths"].values() for m in i
    )
    assert next(v for v in made["variable"] if v["key"] == "token")["value"] == ""
    assert (FOLDER / "README.md").exists()
