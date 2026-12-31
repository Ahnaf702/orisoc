"""Grade the assistant with the fixed questions about the demo data.

Usage: python -m app.cli.evaluate [EMAIL]    as the account EMAIL of the first tenant

Load the demo data first. When a model is on, it answers, so this sends the questions and what the
policy allows to it. The use of tokens is on the page of the AI settings afterwards.
"""

import sys

from app.ai.soc.evaluation import grade
from app.ai.soc.service import Asker
from app.api.deps import Platform
from app.core.config import get_settings
from app.core.tenants import DEFAULT
from app.services.users import ROLE_PERMISSIONS


def main(argv: list[str]) -> int:
    if len(argv) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    platform = Platform(get_settings())
    try:
        services = platform.services(DEFAULT)
        asker = Asker(argv[0] if argv else "evaluation@localhost", ROLE_PERMISSIONS["analyst"])
        found = grade(lambda text: services.soc_assistant.answer(asker, text))
    finally:
        platform.close()
    for r in found.results:
        why = f"  ({r.reason})" if r.reason else ""
        mark = "pass" if r.passed else "FAIL"
        print(f"{mark}  {r.group:<11}{r.seconds:>7.2f} s  {r.written_by:<6}{r.question}{why}")
    for group in ("supported", "ambiguous", "incomplete", "prohibited"):
        print(f"{group}: {found.share(group):.0%}")
    return 0 if found.share() == 1 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
