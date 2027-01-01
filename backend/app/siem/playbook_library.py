"""Ready playbooks from `/playbooks`, and a dry run that shows where a playbook goes.

A dry run does nothing: no action is asked for, no case changes and no log is read. What people
would answer and what actions would bring is given with it. The shipped playbooks carry such
examples as their tests.
"""

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from app.core.config import REPO_ROOT
from app.siem.playbooks import (
    ActionStep,
    BranchStep,
    CallbackStep,
    CheckStep,
    LoopStep,
    NoteStep,
    ParallelStep,
    Playbook,
    QuestionStep,
    SubflowStep,
    WaitStep,
    WindowStep,
    _fill,
    _holds,
)  # fmt: skip

FOLDER = REPO_ROOT / "playbooks"
MAX_STEPS = 400


class Example(BaseModel):
    """One way through a playbook, with what the world answers."""

    model_config = ConfigDict(extra="forbid")
    name: str
    context: dict[str, str] = Field(default_factory=dict)
    answers: dict[str, str] = Field(
        default_factory=dict
    )  # by question. None given: nobody answers in time
    actions: dict[str, Literal["done", "rejected", "failed"]] = Field(
        default_factory=dict
    )  # by step. Otherwise: done
    found: dict[str, int] = Field(default_factory=dict)  # by check: how many records
    callbacks: dict[str, bool] = Field(default_factory=dict)
    expect: Literal["done", "failed", "not_started"] = "done"
    passes: list[str] = Field(default_factory=list)  # steps that it goes through
    avoids: list[str] = Field(default_factory=list)


class Shipped(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z][a-z0-9-]{2,60}$")
    title: str
    playbook: Playbook
    examples: list[Example] = Field(min_length=2)


class DryRun(BaseModel):
    status: Literal["done", "failed", "not_started"]
    why: str = ""
    path: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []


class _Ended(Exception):
    def __init__(self, why: str) -> None:
        self.why = why


def dry_run(playbook: Playbook, example: Example) -> DryRun:
    """Follows the steps with the answers of the example."""
    if missing := [n for n in playbook.evidence if not example.context.get(n, "").strip()]:
        return DryRun(status="not_started", why=f"It needs a value for {', '.join(missing)}.")
    if any(_holds(c, example.context) for c in playbook.trigger.exclude):
        return DryRun(
            status="not_started", why="A condition of the trigger keeps it from starting."
        )
    context: dict[str, Any] = dict(example.context)
    path: list[dict[str, Any]] = []
    actions: list[dict[str, Any]] = []

    def walk(at: str, inside: str) -> None:
        while at:
            if len(path) >= MAX_STEPS:
                raise _Ended("It does not come to an end.")
            step = playbook.steps[at]
            entry: dict[str, Any] = {
                "step": at,
                "title": step.title,
                "type": step.type,
                "inside": inside,
                "result": "done",
            }
            path.append(entry)
            following = step.next
            if isinstance(step, BranchStep):
                hit = next((c for c in step.cases if _holds(c, context)), None)
                following = hit.next if hit else step.next
            elif isinstance(step, QuestionStep):
                answer = example.answers.get(at)
                if answer is None and not step.timeout_minutes:
                    raise _Ended(f"{step.title} waits for an answer that nobody gives.")
                if answer is not None and answer not in step.answers:
                    raise _Ended(f"{answer} is no answer of {step.title}.")
                entry["result"] = answer or "no answer"
                context[f"answer.{at}"] = answer or ""
                following = step.answers[answer] if answer is not None else step.on_timeout
            elif isinstance(step, ActionStep):
                target = _fill(step.target, context)
                result = example.actions.get(at, "done") if target else "failed"
                entry["result"] = result
                actions.append(
                    {
                        "step": at,
                        "action": step.action,
                        "target": target,
                        "adapter": step.adapter,
                        "result": result,
                        "can_be_undone": step.undo_on_stop,
                    }
                )
                if result != "done":
                    if not step.on_failure:
                        raise _Ended(f"{step.title}: {result}")
                    following = step.on_failure
            elif isinstance(step, CheckStep):
                hit_ = example.found.get(at, 0) >= step.at_least
                entry["result"] = "found" if hit_ else "nothing found"
                following = step.found if hit_ else step.next
            elif isinstance(step, CallbackStep):
                worked = example.callbacks.get(at, False)
                entry["result"] = "done" if worked else "failed"
                following = step.next if worked else step.on_failure
                if not worked and not step.on_failure:
                    raise _Ended(f"{step.title}: no report came back")
            elif isinstance(step, ParallelStep | LoopStep):
                following = _inside(step, at, entry)
            elif isinstance(step, NoteStep):
                entry["text"] = _fill(step.text, context)
            elif isinstance(step, SubflowStep):
                entry["result"] = f"{step.playbook} is not followed here"
            elif isinstance(step, WaitStep | WindowStep):
                entry["result"] = "waited"
            at = following

    def _inside(step: ParallelStep | LoopStep, at: str, entry: dict[str, Any]) -> str:
        starts = (
            list(step.branches.values())
            if isinstance(step, ParallelStep)
            else [step.body] * step.times
        )
        worked = 0
        for start in starts:
            try:
                walk(start, at)
                worked += 1
            except _Ended as exc:
                entry["result"] = exc.why
            if isinstance(step, LoopStep) and (
                entry["result"] != "done" or (step.until and _holds(step.until, context))
            ):
                break
        enough = (
            worked == len(starts)
            if isinstance(step, ParallelStep) and step.join == "all"
            else worked > 0 and (entry["result"] == "done" or isinstance(step, ParallelStep))
        )
        if enough:
            return step.next
        if not step.on_failure:
            raise _Ended(f"{step.title}: a part of it failed")
        return step.on_failure

    try:
        walk(playbook.start, "")
    except _Ended as exc:
        return DryRun(status="failed", why=exc.why, path=path, actions=actions)
    return DryRun(status="done", path=path, actions=actions)


def differences(playbook: Playbook, example: Example) -> list[str]:
    """What an example says and the playbook does not do."""
    found = dry_run(playbook, example)
    steps = [p["step"] for p in found.path]
    wrong = (
        []
        if found.status == example.expect
        else [f"It ends as {found.status} ({found.why}) and not as {example.expect}."]
    )
    wrong += [f"It does not pass {s}." for s in example.passes if s not in steps]
    return wrong + [f"It passes {s}." for s in example.avoids if s in steps]


@lru_cache
def load(folder: Path = FOLDER) -> dict[str, Shipped]:
    found = {}
    for file in sorted(folder.glob("*.yml")):
        item = Shipped(**yaml.safe_load(file.read_text()))
        found[item.id] = item
    return found
