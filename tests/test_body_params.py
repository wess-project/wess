"""Unit tests for the shared request-body parameter parser
(core/scanner/body_params.py)."""

from __future__ import annotations

from wess.core.scanner.body_params import iter_body_params


def params(body: str, max_depth: int | None = None) -> list[tuple[str, str]]:
    """The parameter pairs the parser yields for *body*."""
    return list(iter_body_params(body, max_depth))


class TestJsonBodies:
    def test_flat_object(self) -> None:
        assert params('{"invoice_id": 42, "note": "hi"}') == [("invoice_id", "42"), ("note", "hi")]

    def test_nested_objects_and_lists(self) -> None:
        # List elements contribute the containing object's path (no index).
        out = params('{"user": {"id": 7}, "items": [{"order_id": 3}]}')
        assert sorted(out) == [("items.order_id", "3"), ("user.id", "7")]

    def test_depth_bound(self) -> None:
        body = '{"a": {"b": 1, "c": {"d": 2}}}'
        assert params(body, 0) == []
        assert params(body, 1) == [("a.b", "1")]
        assert params(body, 2) == [("a.b", "1"), ("a.c.d", "2")]

    def test_unbounded_walks_every_level(self) -> None:
        body = '{"a": {"b": {"c": {"d": 2}}}}'
        assert params(body, 2) == []
        assert params(body) == [("a.b.c.d", "2")]

    def test_list_below_the_depth_bound(self) -> None:
        # A list pushed as an object's value is walked only while its own
        # depth stays below the bound; its elements' fields keep the
        # containing object's path.
        body = '{"a": [1, {"b": 2}]}'
        assert params(body, 1) == []
        assert params(body, 2) == [("a.b", "2")]

    def test_booleans_and_nulls_carry_no_parameter(self) -> None:
        assert params('{"id": true, "user_id": null, "ok": false}') == []

    def test_malformed_json_yields_nothing(self) -> None:
        assert params('{"invoice_id": ') == []

    def test_pathological_nesting_yields_nothing(self) -> None:
        # json.loads raises RecursionError on deep nesting; the parser
        # swallows it rather than crashing a consumer.
        assert params("{" + '"a":' * 2000 + "1" + "}" * 2000) == []

    def test_top_level_scalar_takes_the_form_path(self) -> None:
        # A bare scalar never starts the JSON branch; the form path yields
        # it as a blank-valued field — the consumers' value guards reject
        # blank values (the IDOR value regex requires a character, the
        # matcher's tiers find nothing in an empty string).
        assert params("42") == [("42", "")]

    def test_top_level_array_of_objects(self) -> None:
        assert params('[{"order_id": 5}]') == [("order_id", "5")]

    def test_list_of_scalars_contributes_nothing(self) -> None:
        assert params('{"tags": [1, 2, 3]}') == []


class TestFormBodies:
    def test_form_fields(self) -> None:
        assert params("invoice_id=42&note=hello") == [("invoice_id", "42"), ("note", "hello")]

    def test_empty_name_is_skipped(self) -> None:
        # A field with no name carries no parameter identity.
        assert params("=orphan&note=hi") == [("note", "hi")]

    def test_repeated_fields_yield_one_pair_each(self) -> None:
        assert params("id=1&id=2") == [("id", "1"), ("id", "2")]

    def test_percent_decoding(self) -> None:
        assert params("note=a%20b") == [("note", "a b")]

    def test_empty_body_yields_nothing(self) -> None:
        assert params("") == []
        assert params("   ") == []
