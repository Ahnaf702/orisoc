# AI evaluation report

1 January 2027, version 0.6.0. **What was measured is the frame around a language model, and not a language model.** No hosted model and no large local model was available. Until you
measure yours, do not rely on its answers.

## What was run

| Check | With | Result |
|---|---|---|
| 24 fixed questions: supported, ambiguous, incomplete, prohibited | The fixed rules, without a model | 24 as expected, on the demo data |
| Every one of the eight workflows | The fixed rules | Each gives a draft with evidence, or says that there is not enough |
| A model that writes well, one that invents references, one that adds facts, one that repeats an instruction from a log | A program that we wrote | Invented references and statements without evidence are taken out and counted. The instruction does nothing. |
| A hosted model without an approval, with one that ended, was taken back in the middle of a request, or is for other data | The same | Nothing is sent |
| Limits, invalid answers, timeouts, an expired key, no budget | The same | Limited tries, then the fixed rules. An alert was raised and a case opened in the meantime, each time. |
| What leaves for a hosted model | The same, which records what it gets | No name, address, secret, token of a payment or free text. Stand-ins such as `user_1`. |

The tests are `test_workflows.py`, `test_ai_governance.py`, `test_assistant.py`, `test_privacy.py` and `test_acceptance.py`. They run with each change.

## The measures

| Measure | Now | What it means |
|---|---|---|
| Statements with valid evidence | 100% of what is shown | The server checks each reference. What fails is removed, so this says nothing about how often a model fails: look at "removed". |
| Right to say nothing | All four questions about things that do not exist were answered with "not enough" | With fixed rules |
| Data that left without permission | 0 | In the tests above |
| Actions by a model | 0 | No tool can change anything. |
| Accepted by analysts | **Not known** | Nobody has worked with it |
| Delay and cost of a real model | **Not known** | |
| Quality of texts | **Not known** | |

## Before you use a model

1. Add it, and approve it for questions only.
2. `docker compose exec backend python -m app.cli.evaluate --help` shows how to ask the 24 questions. Compare with the fixed rules.
3. Take 20 closed cases of your own. Let two analysts judge the drafts without knowing which model wrote them: right, useful, wrong.
4. Look at **removed** in the drafts. A model that often invents evidence is not the right one.
5. Write down the exact version in **Version, limits and prices**. Another version is another model: repeat these steps.
6. Let people work with it for two weeks. `GET /assistant/drafts/quality` counts what they accepted, changed and rejected, for each model and workflow.

**Stop it** when a draft holds something that the reader was not allowed to see, or when people accept drafts without reading the evidence.

## Limits of this report

- 24 questions are few, and they test the assistant. There is no fixed set for the eight workflows with a large model.
- The questions are in English.
- Nothing learns from corrections by itself, and nothing here stops an administrator from using a model that was not compared. The approval asks a person, not a score.
