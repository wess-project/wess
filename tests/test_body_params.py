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


BOUNDARY = "----wessTestBoundary123"
CT = f"multipart/form-data; boundary={BOUNDARY}"
CD = 'Content-Disposition: form-data; name="{}"'


def multipart_body(*parts: tuple[str, str], closing: bool = True) -> str:
    """A multipart body: each part is ``(headers, value)``."""
    out = ""
    for headers, value in parts:
        out += f"--{BOUNDARY}\r\n{headers}\r\n\r\n{value}\r\n"
    if closing:
        out += f"--{BOUNDARY}--\r\n"
    return out


class TestMultipartBodies:
    def test_text_field(self) -> None:
        body = multipart_body((CD.format("note"), "hello"))
        assert list(iter_body_params(body, content_type=CT)) == [("note", "hello")]

    def test_file_part_contributes_its_content(self) -> None:
        part = CD.format("doc") + '; filename="a.txt"\r\nContent-Type: text/plain'
        body = multipart_body((part, "file-content"))
        assert list(iter_body_params(body, content_type=CT)) == [("doc", "file-content")]

    def test_bare_name(self) -> None:
        body = multipart_body(("Content-Disposition: form-data; name=note", "hi"))
        assert list(iter_body_params(body, content_type=CT)) == [("note", "hi")]

    def test_repeated_fields_yield_one_pair_each(self) -> None:
        body = multipart_body((CD.format("id"), "1"), (CD.format("id"), "2"))
        assert list(iter_body_params(body, content_type=CT)) == [("id", "1"), ("id", "2")]

    def test_empty_and_absent_names_are_skipped(self) -> None:
        body = multipart_body(
            (CD.format(""), "orphan"),
            ("Content-Disposition: attachment", "no name parameter"),
            ("Content-Type: text/plain", "no disposition"),
        )
        assert list(iter_body_params(body, content_type=CT)) == []

    def test_truncated_body_yields_the_captured_part(self) -> None:
        body = multipart_body((CD.format("note"), "hel"), closing=False)
        assert list(iter_body_params(body, content_type=CT)) == [("note", "hel")]

    def test_part_without_blank_line_yields_empty_value(self) -> None:
        # Headers with no blank line: a truncated part — the name stands,
        # the value is what was captured (nothing).
        body = f"--{BOUNDARY}\r\n{CD.format('note')}\r\n--{BOUNDARY}--\r\n"
        assert list(iter_body_params(body, content_type=CT)) == [("note", "")]

    def test_value_with_form_garbage_characters(self) -> None:
        # The field value survives '=' , '&' and '--' intact — the form
        # parser's garbage this replaces.
        body = multipart_body((CD.format("note"), "a=b&c--d"))
        assert list(iter_body_params(body, content_type=CT)) == [("note", "a=b&c--d")]

    def test_lf_line_endings(self) -> None:
        body = f"--{BOUNDARY}\n{CD.format('note')}\n\nhello\n--{BOUNDARY}--\n"
        assert list(iter_body_params(body, content_type=CT)) == [("note", "hello")]

    def test_preamble_is_skipped(self) -> None:
        body = "preamble text\r\n" + multipart_body((CD.format("note"), "hi"))
        assert list(iter_body_params(body, content_type=CT)) == [("note", "hi")]

    def test_quoted_boundary(self) -> None:
        body = multipart_body((CD.format("note"), "hi"))
        ct = f'multipart/form-data; boundary="{BOUNDARY}"'
        assert list(iter_body_params(body, content_type=ct)) == [("note", "hi")]

    def test_content_type_without_boundary_falls_through(self) -> None:
        # No boundary: the multipart dispatch doesn't run — the body takes
        # the JSON/form path instead.
        assert list(iter_body_params('{"a": 1}', content_type="multipart/form-data")) == [("a", "1")]


class TestXmlBodies:
    def test_flat_element(self) -> None:
        # The root element is part of the path — like the JSON envelope.
        assert params("<req><invoice_id>42</invoice_id></req>") == [("req.invoice_id", "42")]

    def test_nested_and_repeated_elements(self) -> None:
        out = params("<req><user><id>7</id></user><items><item>1</item><item>2</item></items></req>")
        assert sorted(out) == [("req.items.item", "1"), ("req.items.item", "2"), ("req.user.id", "7")]

    def test_root_leaf(self) -> None:
        assert params("<a>42</a>") == [("a", "42")]

    def test_whitespace_and_indentation_stripped(self) -> None:
        body = "<req>\n  <invoice_id>\n    42\n  </invoice_id>\n</req>"
        assert params(body) == [("req.invoice_id", "42")]

    def test_empty_and_whitespace_leaves_skipped(self) -> None:
        assert params("<req><a></a><b>  </b><c>1</c></req>") == [("req.c", "1")]
        # A whitespace-only root leaf is formatting, not a value.
        assert params("<req>   </req>") == []

    def test_attributes_are_skipped(self) -> None:
        # Namespace declarations dominate the attribute surface — the
        # element text is the parameter.
        assert params('<req invoice_id="42"><a>1</a></req>') == [("req.a", "1")]

    def test_namespace_uris_stripped_from_paths(self) -> None:
        assert params('<req xmlns:x="urn:x"><x:id>7</x:id></req>') == [("req.id", "7")]

    def test_cdata_content_is_text(self) -> None:
        assert params("<req><a><![CDATA[s3cret]]></a></req>") == [("req.a", "s3cret")]

    def test_mixed_content_text_skipped(self) -> None:
        # The container's own text is formatting; only the leaf elements
        # contribute — like a JSON object contributing its keys, not its
        # syntax.
        assert params("<req>label<a>1</a></req>") == [("req.a", "1")]

    def test_html_like_body_parses_as_xml(self) -> None:
        # The '<' sniff takes any well-formed-XML body; an HTML body is
        # well-formed XML and contributes its leaves (harmless: the tiers
        # find nothing in formatting text).
        assert params("<html><body>hi</body></html>") == [("html.body", "hi")]

    def test_depth_bound(self) -> None:
        # A leaf element is contributed by the frame holding it (the JSON
        # walker's scalar rule); containers push within the bound.
        body = "<req><a><b>1</b><c><d>2</d></c></a></req>"
        assert params(body, 0) == []
        assert params(body, 1) == [("req.a.b", "1")]
        assert params(body, 2) == [("req.a.b", "1"), ("req.a.c.d", "2")]

    def test_doctype_and_entity_declarations_are_not_parsed(self) -> None:
        # The entity-expansion attack vector: a body declaring a DOCTYPE
        # or an entity is not parsed at all.
        assert params('<!DOCTYPE r [<!ENTITY a "1">]><req><a>&a;</a></req>') == []
        assert params('<!ENTITY x "1"><req><a>1</a></req>') == []

    def test_malformed_xml_yields_nothing(self) -> None:
        assert params("<req><a>1</req>") == []

    def test_deep_nesting_is_walked(self) -> None:
        # expat parses iteratively and the walk is iterative — a deep body
        # is walked, not crashed (the JSON parser raises RecursionError on
        # the same shape and yields nothing).
        out = list(iter_body_params("<a>" * 2000 + "1" + "</a>" * 2000))
        assert len(out) == 1
        assert out[0][1] == "1"
