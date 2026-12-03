from __future__ import annotations

import pytest

from sigma_evtx.sigma.condition import compile_node, evaluate_with, parse_condition, to_text
from sigma_evtx.sigma.values import SigmaError, UnsupportedFeature

IDS = ["selection", "selection_img", "selection_cli", "filter_main_a", "filter_optional_b", "_helper", "keywords"]


def run(condition: str, true: set[str]) -> bool:
    node = parse_condition(condition, IDS)
    results = {name: name in true for name in IDS}
    compiled = compile_node(node, {name: (lambda _e, n=name: results[n]) for name in IDS})
    interpreted = evaluate_with(node, results)
    assert compiled(None) is interpreted  # the closure compiler and the interpreter must agree
    return interpreted


def test_precedence_not_and_or():
    # not > and > or
    assert (
        to_text(parse_condition("selection or selection_img and not keywords", IDS))
        == "(selection or (selection_img and not keywords))"
    )
    assert run("selection or selection_img and not keywords", {"selection"})
    assert not run("selection_img and not keywords", {"selection_img", "keywords"})


def test_parentheses():
    assert not run("(selection or selection_img) and keywords", {"selection"})
    assert run("(selection or selection_img) and keywords", {"selection_img", "keywords"})


def test_keywords_are_case_insensitive():
    assert run("selection AND NOT keywords", {"selection"})


def test_one_of_and_all_of_patterns():
    assert run("all of selection_*", {"selection_img", "selection_cli"})
    assert not run("all of selection_*", {"selection_img"})
    assert run("1 of selection_*", {"selection_cli"})
    assert run("any of selection_*", {"selection_cli"})
    assert run("selection and not 1 of filter_*", {"selection"})
    assert not run("selection and not 1 of filter_*", {"selection", "filter_optional_b"})


def test_them_skips_underscore_identifiers():
    node = parse_condition("all of them", IDS)
    assert "_helper" not in to_text(node)
    assert run("1 of them", {"keywords"})
    assert not run("1 of them", {"_helper"})


def test_double_not():
    assert run("not not selection", {"selection"})


@pytest.mark.parametrize(
    "bad",
    [
        "selection and",
        "(selection",
        "selection)",
        "unknown_id",
        "1 of nomatch_*",
        "and selection",
        "",
        "selection selection_img",
    ],
)
def test_errors(bad):
    with pytest.raises(SigmaError):
        parse_condition(bad, IDS)


def test_aggregation_is_unsupported():
    with pytest.raises(UnsupportedFeature, match="correlation"):
        parse_condition("selection | count() by IpAddress > 5", IDS)
