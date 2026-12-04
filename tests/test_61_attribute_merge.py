#!/usr/bin/env python
"""Tests for same-name multi-value attribute merging and type-conflict
adjudication.

Covers the acceptance criteria for UID 68093:

* merge rules for same-name multi-value attributes;
* deterministic type-conflict adjudication with a unique conclusion;
* conflict-source (IdP/attribute occurrence) annotation;
* a structural ``attribute name - value list - source IdP - verdict`` table;
* compatibility with the existing ``to_local`` / ``list_to_local`` interface;
* the four required boundaries: same name/type multi-value, same name with
  different types, case-different names, and empty value lists;
* the 5000-value / 50 ms performance gate.
"""

import time
import types

import pytest

from saml2 import NAMESPACE
from saml2 import ExtensionElement
from saml2 import saml
from saml2.attribute_converter import AttributeConverter
from saml2.attribute_converter import AttributeMergeTable
from saml2.attribute_converter import build_attribute_merge_table
from saml2.attribute_converter import list_to_local
from saml2.attribute_converter import list_to_local_with_table
from saml2.attribute_converter import to_local
from saml2.attribute_converter import to_local_with_table
from saml2.attribute_merge import Decision
from saml2.attribute_merge import ValueType
from saml2.attribute_merge import canonical_name
from saml2.attribute_merge import classify_value
from saml2.attribute_merge import merge_values

BASIC_NF = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
UNSPECIFIED_NF = "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"
IDP_ENTITY_ID = "https://idp.example.com"
PERSISTENT_FORMAT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
ANY_FORMAT = PERSISTENT_FORMAT


def make_converter(mapping=None, name_format=BASIC_NF):
    converter = AttributeConverter(name_format)
    fro = mapping or {
        "uid": "uid",
        "mail": "mail",
        "displayname": "displayName",
        "cn": "cn",
    }
    converter._fro = dict(fro)
    converter._to = {local.lower(): wire for wire, local in fro.items()}
    return converter


def string_attribute(name, values, name_format=BASIC_NF):
    return saml.Attribute(
        name=name,
        name_format=name_format,
        attribute_value=[saml.AttributeValue(text=value) for value in values],
    )


def structured_attribute(name, text="structured", tag="NameID", name_format=BASIC_NF):
    extension = ExtensionElement(
        tag,
        NAMESPACE,
        attributes={
            "Format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        },
        text=text,
    )
    return saml.Attribute(
        name=name,
        name_format=name_format,
        attribute_value=[saml.AttributeValue(extension_elements=[extension])],
    )


class TestTableStructure:
    def test_table_has_four_required_columns(self):
        table = build_attribute_merge_table(
            [make_converter()],
            [string_attribute("uid", ["alice"])],
            source_idp=IDP_ENTITY_ID,
        )

        assert isinstance(table, AttributeMergeTable)
        assert len(table.rows) == 1
        row = table.rows[0]

        # Structural columns: attribute name / value list / source IdP / verdict.
        assert row.name == "uid"
        assert row.values == ["alice"]
        assert row.source_idp == IDP_ENTITY_ID
        assert row.decision is row.verdict
        assert row.verdict.unique is True

        record = table.as_table()[0]
        assert record["属性名"] == "uid"
        assert record["取值列表"] == ["alice"]
        assert record["来源 IdP"] == IDP_ENTITY_ID
        assert record["裁决结果"] == row.verdict
        assert record["name"] == "uid"
        assert record["values"] == ["alice"]
        assert record["source_idp"] == IDP_ENTITY_ID
        assert record["decision"] == row.verdict

        # Mapping-style access on the row itself.
        assert row["属性名"] == "uid"
        assert row["取值列表"] == ["alice"]
        assert row["来源 IdP"] == IDP_ENTITY_ID
        assert row["裁决结果"] == row.verdict

    def test_one_unique_verdict_per_canonical_name(self):
        attrs = [
            string_attribute("uid", ["a"]),
            structured_attribute("uid", text="s"),
            string_attribute("Mail", ["m@example.com"], UNSPECIFIED_NF),
            string_attribute("MAIL", ["m2@example.com"], UNSPECIFIED_NF),
            string_attribute("cn", ["Ada"]),
        ]
        table = build_attribute_merge_table([make_converter()], attrs, source_idp=IDP_ENTITY_ID)

        canonical = [row.canonical_name for row in table.rows]
        assert len(canonical) == len(set(canonical))
        for row in table.rows:
            assert row.verdict.unique is True
            assert isinstance(str(row.verdict), str)


class TestBoundaries:
    def test_same_name_same_type_multi_value(self):
        attrs = [
            string_attribute("uid", ["alice"]),
            string_attribute("uid", ["bob", "carol"]),
        ]
        ava, table = list_to_local_with_table([make_converter()], attrs, source_idp=IDP_ENTITY_ID)

        assert ava == {"uid": ["alice", "bob", "carol"]}
        row = table["uid"]
        assert row.values == ["alice", "bob", "carol"]
        assert row.resolved_values == ["alice", "bob", "carol"]
        assert str(row.decision) == Decision.MERGED.value
        assert row.decision == "merged"
        assert all(record.value_type is ValueType.STRING for record in row.records)
        assert len(row.records) == 3
        # Every value keeps its source annotation.
        assert all(record.source_idp == IDP_ENTITY_ID for record in row.records)

    def test_same_name_different_types_is_adjudicated_to_scalar(self):
        attrs = [
            string_attribute("uid", ["alice"]),
            structured_attribute("uid", text="struct-alice"),
        ]
        ava, table = list_to_local_with_table([make_converter()], attrs, source_idp=IDP_ENTITY_ID)

        # The local-user mapping now always sees the canonical scalar identity.
        assert ava == {"uid": ["alice"]}
        row = table["uid"]
        assert row.is_conflict is True
        assert str(row.decision) == Decision.TYPE_CONFLICT_RESOLVED.value
        assert row.verdict.winning_type == ValueType.STRING.value
        assert row.verdict.conflicting_types == (ValueType.STRUCTURED.value,)
        assert row.resolved_values == ["alice"]
        # The complete collected list is preserved in the table.
        assert row.values == ["alice", {"NameID": {"format": PERSISTENT_FORMAT, "value": "struct-alice"}}]

        # Conflict sources are annotated with IdP, wire name and occurrence.
        sources = row.conflict_sources
        assert len(sources) == 1
        assert sources[0]["value_type"] == "structured"
        assert sources[0]["source_idp"] == IDP_ENTITY_ID
        assert sources[0]["attribute_name"] == "uid"
        assert sources[0]["name_format"] == BASIC_NF
        assert sources[0]["occurrence"] == 1
        assert row.source_idps == [IDP_ENTITY_ID]

    def test_type_conflict_order_independent(self):
        # Structured value arrives first; the scalar must still win.
        attrs = [
            structured_attribute("uid", text="struct-first"),
            string_attribute("uid", ["alice"]),
        ]
        ava, table = list_to_local_with_table([make_converter()], attrs)
        assert ava == {"uid": ["alice"]}
        assert str(table["uid"].decision) == "type_conflict_resolved"

    def test_mixed_python_types_use_total_precedence(self):
        row = merge_values(
            "uid",
            ["alice", 42, {"extension": True}, None, ""],
            source_idp=IDP_ENTITY_ID,
        )
        # Non-empty string has the highest precedence for user mapping.
        assert row.resolved_values == ["alice"]
        assert str(row.decision) == "type_conflict_resolved"
        assert set(row.verdict.conflicting_types) == {
            "integer",
            "structured",
            "null",
            "empty",
        }

        # No scalar string: structured beats empty/null.
        row2 = merge_values("profile", [{"a": 1}, "", None])
        assert row2.resolved_values == [{"a": 1}]
        assert row2.verdict.winning_type == "structured"

    def test_case_different_same_name_merged(self):
        attrs = [
            string_attribute("Mail", ["alice@example.com"], UNSPECIFIED_NF),
            string_attribute("MAIL", ["alt@example.com"], UNSPECIFIED_NF),
        ]
        # No configured converters: the default converter's lcd path keeps the
        # raw wire name, reproducing the case-split keys of the old behaviour.
        ava, table = list_to_local_with_table([], attrs)

        assert len(table.rows) == 1
        row = table.rows[0]
        assert row.canonical_name == canonical_name("Mail") == "mail"
        assert set(row.values) == {"alice@example.com", "alt@example.com"}
        assert str(row.decision) == Decision.CASE_VARIANT_MERGED.value
        # The compatible ava exposes a single merged key (first-seen spelling).
        assert list(ava.keys()) == [row.name]
        assert ava[row.name] == ["alice@example.com", "alt@example.com"]

    def test_case_different_names_after_mapping(self):
        attrs = [string_attribute("uid", ["alice"]), string_attribute("UID", ["bob"])]
        ava, table = list_to_local_with_table([make_converter()], attrs)
        assert ava == {"uid": ["alice", "bob"]}
        assert str(table["uid"].decision) == "case_variant_merged"

    def test_empty_value_list(self):
        attrs = [
            saml.Attribute(name="displayName", name_format=BASIC_NF, attribute_value=[]),
            saml.Attribute(
                name="cn",
                name_format=BASIC_NF,
                attribute_value=[saml.AttributeValue(text="")],
            ),
        ]
        ava, table = list_to_local_with_table([make_converter()], attrs, source_idp=IDP_ENTITY_ID)

        assert ava["displayName"] == []
        empty_row = table["displayName"]
        assert empty_row.values == []
        assert empty_row.resolved_values == []
        assert str(empty_row.decision) == Decision.EMPTY.value
        assert empty_row.verdict.rule == "empty_value_list"

        assert ava["cn"] == [""]
        cn_row = table["cn"]
        assert str(cn_row.decision) == Decision.EMPTY.value
        assert cn_row.resolved_values == [""]

    def test_empty_and_real_values_adjudicate_to_real(self):
        attrs = [
            string_attribute("uid", [""]),
            string_attribute("uid", ["bob"]),
        ]
        ava, table = list_to_local_with_table([make_converter()], attrs)
        assert ava == {"uid": ["bob"]}
        row = table["uid"]
        assert str(row.decision) == "type_conflict_resolved"
        assert row.verdict.conflicting_types == ("empty",)

    def test_merge_values_empty_input(self):
        row = merge_values("uid", [])
        assert row.values == []
        assert row.resolved_values == []
        assert str(row.decision) == "empty"


class TestCompatibility:
    def test_list_to_local_legacy_signature_and_shape(self):
        attrs = [string_attribute("uid", ["alice"]), string_attribute("mail", ["a@b.c"])]
        acs = [make_converter()]

        # Old positional calling convention still works and returns dict[str, list].
        ava = list_to_local(acs, attrs)
        assert ava == {"uid": ["alice"], "mail": ["a@b.c"]}
        assert all(isinstance(values, list) for values in ava.values())

        ava_unknown = list_to_local(acs, attrs, True)
        assert ava_unknown == ava

    def test_to_local_accepts_statement(self):
        statement = saml.AttributeStatement([string_attribute("uid", ["alice"]), structured_attribute("uid", text="s")])
        ava = to_local([make_converter()], statement)
        assert ava == {"uid": ["alice"]}

        ava, table = to_local_with_table([make_converter()], statement, source_idp=IDP_ENTITY_ID)
        assert ava == {"uid": ["alice"]}
        assert table["uid"].source_idp == IDP_ENTITY_ID

    def test_xml_assertion_with_duplicate_typed_attributes(self):
        xml = f"""<?xml version="1.0" encoding="utf-8"?>
<saml2:AttributeStatement xmlns:saml2="urn:oasis:names:tc:SAML:2.0:assertion"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:xs="http://www.w3.org/2001/XMLSchema">
  <saml2:Attribute Name="uid" NameFormat="{BASIC_NF}">
    <saml2:AttributeValue xsi:type="xs:string">alice</saml2:AttributeValue>
  </saml2:Attribute>
  <saml2:Attribute Name="uid" NameFormat="{BASIC_NF}">
    <saml2:AttributeValue>
      <saml2:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">
        xml-struct
      </saml2:NameID>
    </saml2:AttributeValue>
  </saml2:Attribute>
  <saml2:Attribute Name="UID" NameFormat="{BASIC_NF}">
    <saml2:AttributeValue>alice-plus</saml2:AttributeValue>
  </saml2:Attribute>
</saml2:AttributeStatement>"""
        statement = saml.attribute_statement_from_string(xml)
        ava, table = to_local_with_table([make_converter()], statement, source_idp=IDP_ENTITY_ID)
        # Unique canonical conclusion: scalar identity values only.
        assert ava["uid"] == ["alice", "alice-plus"]
        row = table["uid"]
        assert str(row.decision) == Decision.TYPE_CONFLICT_RESOLVED.value
        assert row.source_idp == IDP_ENTITY_ID
        assert len(table.rows) == 1

    def test_classify_value(self):
        assert classify_value("x") is ValueType.STRING
        assert classify_value("  ") is ValueType.EMPTY
        assert classify_value("") is ValueType.EMPTY
        assert classify_value(None) is ValueType.NULL
        assert classify_value(True) is ValueType.BOOLEAN
        assert classify_value(3) is ValueType.INTEGER
        assert classify_value(1.5) is ValueType.NUMBER
        assert classify_value({"a": 1}) is ValueType.STRUCTURED
        assert classify_value(["a"]) is ValueType.LIST


class TestResponseIntegration:
    def _response(self):
        from saml2.response import AuthnResponse

        sec_context = types.SimpleNamespace(correctly_signed_response=lambda *args, **kwargs: True)
        response = AuthnResponse(sec_context, [make_converter()], "https://sp.example.com")

        class _Issuer:
            text = IDP_ENTITY_ID

        class _Response:
            issuer = _Issuer()

        response.response = _Response()
        return response

    def test_read_attribute_statement_records_idp_table(self):
        response = self._response()
        statement = saml.AttributeStatement([string_attribute("uid", ["alice"]), structured_attribute("uid", text="s")])
        ava = response.read_attribute_statement(statement)

        assert ava == {"uid": ["alice"]}
        table = response.attribute_merge_table
        assert len(table.rows) == 1
        assert table["uid"].source_idp == IDP_ENTITY_ID
        assert table["uid"].is_conflict

    def test_get_identity_single_statement_adjudicates(self):
        response = self._response()
        statement = saml.AttributeStatement(
            [
                string_attribute("uid", ["alice"]),
                structured_attribute("uid", text="s"),
                string_attribute("cn", ["Ada"]),
            ]
        )
        assertion = saml.Assertion(attribute_statement=[statement])
        response.assertions = [assertion]
        response.assertion = assertion

        identity = response.get_identity()
        # The mapping interface returns the adjudicated scalar values.
        assert identity == {"uid": ["alice"], "cn": ["Ada"]}

        table = response.attribute_merge_table
        assert table["uid"].is_conflict
        assert table["uid"].source_idp == IDP_ENTITY_ID
        assert table["cn"].values == ["Ada"]

    def test_get_identity_repeated_calls_are_idempotent(self):
        response = self._response()
        statement = saml.AttributeStatement([string_attribute("uid", ["alice"]), string_attribute("uid", ["bob"])])
        assertion = saml.Assertion(attribute_statement=[statement])
        response.assertions = [assertion]
        response.assertion = assertion

        first = response.get_identity()
        second = response.get_identity()

        assert first == {"uid": ["alice", "bob"]}
        assert second == {"uid": ["alice", "bob"]}
        table = response.attribute_merge_table
        assert table["uid"].values == ["alice", "bob"]
        assert len(table["uid"].records) == 2

    def test_table_aggregates_multiple_statements_with_legacy_ava(self):
        response = self._response()
        first = saml.AttributeStatement([string_attribute("uid", ["alice"])])
        second = saml.AttributeStatement([string_attribute("uid", ["bob"])])
        assertion = saml.Assertion(attribute_statement=[first, second])
        response.assertions = [assertion]
        response.assertion = assertion

        identity = response.get_identity()
        # Historical get_identity accumulation uses dict.update per statement.
        assert identity["uid"] == ["bob"]
        # The provenance table merges the same name across statements once.
        row = response.attribute_merge_table["uid"]
        assert row.values == ["alice", "bob"]
        assert str(row.decision) == Decision.MERGED.value
        assert row.source_idp == IDP_ENTITY_ID


class TestPerformance:
    def test_5000_values_mapping_under_50ms(self):
        values_per_attribute = 10
        attributes = [
            string_attribute("uid", [f"user-{index}-{value_index}" for value_index in range(values_per_attribute)])
            for index in range(5000 // values_per_attribute)
        ]
        assert sum(len(attr.attribute_value) for attr in attributes) == 5000
        acs = [make_converter()]

        # Warm up any one-time setup.
        list_to_local_with_table(acs, attributes)

        started = time.perf_counter()
        ava, table = list_to_local_with_table(acs, attributes, source_idp=IDP_ENTITY_ID)
        elapsed_ms = (time.perf_counter() - started) * 1000

        assert len(ava["uid"]) == 5000
        assert len(table) == 1
        assert elapsed_ms < 50.0, f"mapping 5000 values took {elapsed_ms:.2f} ms"

    def test_5000_values_pure_merge_under_50ms(self):
        started = time.perf_counter()
        row = merge_values("uid", [f"user-{index}" for index in range(5000)], source_idp=IDP_ENTITY_ID)
        elapsed_ms = (time.perf_counter() - started) * 1000

        assert len(row.values) == 5000
        assert elapsed_ms < 50.0, f"merging 5000 values took {elapsed_ms:.2f} ms"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
