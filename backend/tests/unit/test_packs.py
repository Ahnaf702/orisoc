"""The obligation packs: complete, honest about their source, and bound to controls that exist."""

import pytest

from app.compliance import packs
from app.compliance.checks import CHECKS
from app.services.roles import TEMPLATES
from app.services.users import ROLE_PERMISSIONS


def test_the_content_fits_together() -> None:
    assert packs.problems() == []


@pytest.mark.parametrize("pack", packs.packs(), ids=lambda p: p.id)
def test_a_pack_names_its_source_and_invents_nothing(pack: packs.Pack) -> None:
    for instrument in pack.instruments:
        assert instrument.issuer, instrument.id
        assert instrument.checked == "none" or instrument.checked_at, instrument.id
        for clause in instrument.clauses:
            # Numbers from nowhere are a made-up duty.
            numbers = clause.conditions.model_dump(exclude_none=True) or clause.duty
            if instrument.checked == "none" and numbers:
                assert clause.unconfirmed, (
                    f"{instrument.id} {clause.id} has a number that nobody checked"
                )


def test_every_automatic_control_has_a_check() -> None:
    for control in packs.controls().values():
        if control.check:
            assert control.check in CHECKS, control.id


def test_role_templates_use_known_rights_and_keep_duties_apart() -> None:
    known = set().union(*ROLE_PERMISSIONS.values()) | {"restricted:read"}
    for name, (text, rights) in TEMPLATES.items():
        assert text.endswith("."), name
        assert set(rights) <= known, name
    for one, other in (("playbooks:write", "response:approve"), ("compliance:write", "compliance:approve"),
                       ("reports:author", "reports:approve"), ("audits:write", "compliance:write")):  # fmt: skip
        both = [n for n, (_, rights) in TEMPLATES.items() if {one, other} <= set(rights)]
        assert both == [], f"{one} and {other} belong to two people"
