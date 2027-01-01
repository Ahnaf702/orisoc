"""How a report looks on paper: what a reader would complain about, without a picture."""

from datetime import UTC, datetime
from typing import Any

import pytest

from app.reporting.formats import Head, Words, _Pdf


@pytest.fixture
def pdf() -> _Pdf:
    doc: dict[str, Any] = {
        "brand": {"color": "#0369a1", "name": "", "footer": ""},
        "class": "internal",
        "title": "Example",
    }
    made = _Pdf(doc, Head("0" * 8, "draft", 1, "a@example.com", datetime.now(UTC), ""), Words("en"))
    made.add_page()
    return made


def test_a_table_below_a_chart_keeps_its_white_paper(pdf: _Pdf) -> None:
    before = pdf.fill_color
    pdf.bars(["one", "two"], [1.0, 2.0])
    assert pdf.fill_color == before


def test_words_do_not_break_when_there_is_room(pdf: _Pdf) -> None:
    header = ["Control", "Title", "State", "Exception", "Used by"]
    row = ["LOG-06", "Archives can be read again", "unknown", "yes", "Guideline on ICT Security 5.17, " * 12]  # fmt: skip
    widths = pdf._widths([header, row])
    assert sum(widths) == pytest.approx(pdf.epw)
    pdf.set_font(pdf.face, "B", 7.5)
    for name, width in zip(header, widths, strict=True):
        assert width >= max(pdf.get_string_width(w) for w in name.split()) + 2
    assert widths[4] == max(widths)


def test_twenty_columns_still_fit_on_the_page(pdf: _Pdf) -> None:
    widths = pdf._widths([[f"Heading{n}" for n in range(20)], ["a-long-word-here"] * 20])
    assert sum(widths) == pytest.approx(pdf.epw)
