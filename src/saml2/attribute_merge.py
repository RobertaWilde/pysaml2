#!/usr/bin/env python
#
"""Merge rules and type-conflict adjudication for SAML attributes.

An assertion can contain several ``<Attribute>`` elements that map to the
same local attribute name.  This happens when the same wire name is repeated,
when names differ only by case, when different name formats/maps converge on
one local name, or when one of the values is a structured extension (for
example a ``NameID`` element) instead of plain scalar text.

The historical conversion path concatenated the converted value lists with
``list.extend`` and handed the resulting heterogeneous list to the local-user
mapping.  A mapper that inspected the first entry could therefore pick an
empty string or a structured dictionary instead of the canonical scalar
identity value.

This module provides the missing deterministic layer:

* :func:`classify_value` tags every converted value with its runtime type;
* :class:`AttributeMergeTable` is the required
  ``attribute name - value list - source IdP - adjudication result`` table;
* each :class:`AttributeMergeRow` keeps the complete collected value list with
  per-value provenance and exactly one :class:`Verdict` (the unique
  adjudication conclusion);
* :meth:`AttributeMergeTable.to_ava` returns a plain
  ``{local name: [values]}`` dictionary that is drop-in compatible with
  :func:`saml2.attribute_converter.list_to_local`.

The adjudication rule is a total, deterministic type precedence
(:data:`DEFAULT_TYPE_PRECEDENCE`): plain non-empty scalar strings are the
canonical form for local-user mapping, followed by other scalars, structured
extension values, nested lists and finally empty/null values.  When several
type classes coexist the values of the winning class form the adjudicated
value list; every losing value stays recorded in the table together with its
source IdP and wire attribute name.
"""

from __future__ import annotations

from enum import Enum
import logging
from typing import Any
from typing import Iterable
from typing import Mapping
from typing import Optional
from typing import Sequence

logger = logging.getLogger(__name__)

__all__ = [
    "ValueType",
    "Decision",
    "Verdict",
    "ValueRecord",
    "AttributeOccurrence",
    "AttributeMergeRow",
    "AttributeMergeTable",
    "MergeTable",
    "ConflictTable",
    "AttributeConflictTable",
    "MergeRow",
    "ConflictRecord",
    "AttributeConflictRecord",
    "AdjudicationResult",
    "DEFAULT_TYPE_PRECEDENCE",
    "classify_value",
    "canonical_name",
    "adjudicate",
    "merge_values",
    "merge_occurrences",
    "merge_attribute_values",
    "build_merge_table",
]


class ValueType(str, Enum):
    """Canonical type classes used by the merge/adjudication rules."""

    STRING = "string"
    EMPTY = "empty"
    NULL = "null"
    BOOLEAN = "boolean"
    INTEGER = "integer"
    NUMBER = "number"
    STRUCTURED = "structured"
    LIST = "list"
    OTHER = "other"


class Decision(str, Enum):
    """The unique adjudication code for one merged attribute."""

    SINGLE = "single"
    MERGED = "merged"
    CASE_VARIANT_MERGED = "case_variant_merged"
    TYPE_CONFLICT_RESOLVED = "type_conflict_resolved"
    EMPTY = "empty"


#: Lower rank wins.  Scalar text is the form consumed by local-user mapping;
#: empty/null values can never be a valid identity and rank last.
DEFAULT_TYPE_PRECEDENCE: Mapping[ValueType, int] = {
    ValueType.STRING: 0,
    ValueType.BOOLEAN: 1,
    ValueType.INTEGER: 2,
    ValueType.NUMBER: 3,
    ValueType.STRUCTURED: 4,
    ValueType.LIST: 5,
    ValueType.NULL: 6,
    ValueType.EMPTY: 7,
    ValueType.OTHER: 8,
}


def classify_value(value: Any) -> ValueType:
    """Classify a converted attribute value by its runtime type.

    The SAML converter yields ``str`` for plain ``AttributeValue`` text and
    ``dict`` for parsed extension elements.  Direct callers may also pass
    other Python scalars; ``bool`` is checked before ``int`` because
    :class:`bool` is a subclass of :class:`int`.
    """
    if value is None:
        return ValueType.NULL
    if isinstance(value, bool):
        return ValueType.BOOLEAN
    if isinstance(value, str):
        return ValueType.EMPTY if value.strip() == "" else ValueType.STRING
    if isinstance(value, int):
        return ValueType.INTEGER
    if isinstance(value, (float, complex)):
        return ValueType.NUMBER
    if isinstance(value, Mapping):
        return ValueType.STRUCTURED
    if isinstance(value, (list, tuple, set, frozenset)):
        return ValueType.LIST
    return ValueType.OTHER


def canonical_name(name: Optional[str]) -> str:
    """Return the case-folded grouping identity of an attribute name."""
    if name is None:
        return ""
    return str(name).strip().lower()


class Verdict(str):
    """The adjudication result cell of a merge table row.

    It is a string subclass carrying the stable :class:`Decision` code so it
    compares equal to plain strings (``verdict == "merged"``) while exposing
    the resolved values and conflict metadata.  A row always has exactly one
    verdict.
    """

    __slots__ = (
        "decision",
        "rule",
        "resolved_values",
        "winning_type",
        "conflicting_types",
        "case_variant",
        "unique",
    )

    def __new__(
        cls,
        decision: Any,
        *,
        rule: str = "",
        resolved_values: Optional[Sequence[Any]] = None,
        winning_type: Optional[str] = None,
        conflicting_types: Sequence[str] = (),
        case_variant: bool = False,
    ) -> "Verdict":
        if isinstance(decision, Decision):
            code = decision.value
            decision_enum = decision
        else:
            code = str(decision)
            try:
                decision_enum = Decision(code)
            except ValueError:
                decision_enum = Decision.MERGED
        obj = str.__new__(cls, code)
        obj.decision = decision_enum
        obj.rule = rule
        obj.resolved_values = list(resolved_values or [])
        obj.winning_type = winning_type
        obj.conflicting_types = tuple(conflicting_types)
        obj.case_variant = bool(case_variant)
        # Adjudication is total and deterministic: exactly one conclusion.
        obj.unique = True
        return obj

    @property
    def outcome(self) -> str:
        return str(self)

    @property
    def winner(self) -> list:
        return list(self.resolved_values)

    @property
    def is_conflict(self) -> bool:
        return self.decision is Decision.TYPE_CONFLICT_RESOLVED

    def as_dict(self) -> dict:
        return {
            "decision": str(self),
            "rule": self.rule,
            "resolved_values": list(self.resolved_values),
            "winning_type": self.winning_type,
            "conflicting_types": list(self.conflicting_types),
            "case_variant": self.case_variant,
            "unique": self.unique,
        }

    def __repr__(self) -> str:
        return f"Verdict({str(self)!r}, resolved={self.resolved_values!r})"


class ValueRecord:
    """One collected value with its type and conflict-source provenance."""

    __slots__ = (
        "value",
        "value_type",
        "source_idp",
        "attribute_name",
        "friendly_name",
        "name_format",
        "occurrence",
        "value_index",
        "order",
        "xml_type",
    )

    def __init__(
        self,
        value: Any,
        value_type: ValueType,
        *,
        source_idp: Optional[str] = None,
        attribute_name: Optional[str] = None,
        friendly_name: Optional[str] = None,
        name_format: Optional[str] = None,
        occurrence: int = 0,
        value_index: int = 0,
        order: int = 0,
        xml_type: Optional[str] = None,
    ) -> None:
        self.value = value
        self.value_type = value_type
        self.source_idp = source_idp
        self.attribute_name = attribute_name
        self.friendly_name = friendly_name
        self.name_format = name_format
        self.occurrence = occurrence
        self.value_index = value_index
        self.order = order
        self.xml_type = xml_type

    def as_dict(self) -> dict:
        return {
            "value": self.value,
            "value_type": self.value_type.value if isinstance(self.value_type, ValueType) else str(self.value_type),
            "source_idp": self.source_idp,
            "attribute_name": self.attribute_name,
            "friendly_name": self.friendly_name,
            "name_format": self.name_format,
            "occurrence": self.occurrence,
            "value_index": self.value_index,
            "xml_type": self.xml_type,
        }

    def __repr__(self) -> str:
        return f"ValueRecord({self.value!r}, type={self.value_type.value}, source={self.source_idp!r})"


class AttributeOccurrence:
    """The converted result of one SAML ``<Attribute>`` occurrence."""

    __slots__ = (
        "local_key",
        "values",
        "raw_name",
        "friendly_name",
        "name_format",
        "source_idp",
        "occurrence",
        "xml_types",
    )

    def __init__(
        self,
        local_key: str,
        values: Sequence[Any],
        *,
        raw_name: Optional[str] = None,
        friendly_name: Optional[str] = None,
        name_format: Optional[str] = None,
        source_idp: Optional[str] = None,
        occurrence: int = 0,
        xml_types: Optional[Sequence[Optional[str]]] = None,
    ) -> None:
        self.local_key = local_key
        self.values = list(values or [])
        self.raw_name = raw_name
        self.friendly_name = friendly_name
        self.name_format = name_format
        self.source_idp = source_idp
        self.occurrence = occurrence
        self.xml_types = list(xml_types or [])

    def __repr__(self) -> str:
        return f"AttributeOccurrence({self.raw_name!r} -> {self.local_key!r}, {len(self.values)} values)"


#: Mapping keys accepted by :meth:`AttributeMergeRow.__getitem__`, covering the
#: structural column names used by the specification and common aliases.
_ROW_KEY_ALIASES = {
    "name": "name",
    "attribute_name": "name",
    "attr_name": "name",
    "local_name": "name",
    "属性名": "name",
    "属性名称": "name",
    "values": "values",
    "value_list": "values",
    "all_values": "values",
    "merged_values": "values",
    "取值列表": "values",
    "取值": "values",
    "值列表": "values",
    "source_idp": "source_idp",
    "idp": "source_idp",
    "source": "source_idp",
    "idp_entity_id": "source_idp",
    "来源idp": "source_idp",
    "来源 IdP": "source_idp",
    "来源IDP": "source_idp",
    "来源": "source_idp",
    "decision": "verdict",
    "verdict": "verdict",
    "result": "verdict",
    "adjudication": "verdict",
    "adjudication_result": "verdict",
    "裁决结果": "verdict",
    "裁决": "verdict",
    "裁定结果": "verdict",
}


class AttributeMergeRow:
    """One row of the merge table for a single canonical attribute name.

    The row exposes the four required columns directly:

    * :attr:`name` -- the attribute (local) name;
    * :attr:`values` -- the complete collected value list, in assertion order;
    * :attr:`source_idp` -- the source IdP (first/primary source);
    * :attr:`decision` / :attr:`verdict` -- the unique adjudication result.

    Full per-value provenance is available through :attr:`records` and the
    conflict sources through :attr:`conflict_sources`.
    """

    def __init__(
        self,
        name: str,
        records: Sequence[ValueRecord],
        *,
        canonical: Optional[str] = None,
        source_idp: Optional[str] = None,
        verdict: Optional[Verdict] = None,
        raw_names: Optional[Sequence[str]] = None,
        precedence: Optional[Mapping[ValueType, int]] = None,
    ) -> None:
        self.name = name
        self.canonical_name = canonical or canonical_name(name)
        self.records = list(records)
        self.raw_names = list(raw_names or [])
        self._source_idp = source_idp
        self.precedence = dict(precedence or DEFAULT_TYPE_PRECEDENCE)
        self._verdict = verdict
        self._dirty = verdict is None

    def _case_variant(self) -> bool:
        """True when two wire names are equal after case-folding but differ
        in spelling (e.g. ``uid`` vs ``UID``)."""
        names = [str(name).strip() for name in self.raw_names if name]
        for left_index, left in enumerate(names):
            left_folded = left.lower()
            for right in names[left_index + 1 :]:
                if left != right and left_folded == right.strip().lower():
                    return True
        return False

    def refresh(self) -> Verdict:
        """Re-run the deterministic adjudication over all collected records."""
        self._verdict = adjudicate(
            self.name,
            self.records,
            precedence=self.precedence,
            case_variant=self._case_variant(),
        )
        self._dirty = False
        return self._verdict

    @property
    def verdict(self) -> Verdict:
        if self._dirty or self._verdict is None:
            self.refresh()
        return self._verdict

    @verdict.setter
    def verdict(self, value: Verdict) -> None:
        self._verdict = value
        self._dirty = False

    @property
    def values(self) -> list:
        """The full collected value list (all occurrences, all types)."""
        return [record.value for record in self.records]

    @property
    def attr_name(self) -> str:
        """Alias for :attr:`name` (the attribute-name column)."""
        return self.name

    @property
    def value_list(self) -> list:
        """Alias for :attr:`values` (the value-list column)."""
        return self.values

    @property
    def decision(self) -> Optional[Verdict]:
        return self.verdict

    @property
    def resolved_values(self) -> list:
        """The adjudicated value list used for local-user mapping."""
        if self.verdict is None:
            return list(self.values)
        return list(self.verdict.resolved_values)

    @property
    def source_idp(self) -> Optional[str]:
        if self._source_idp is not None:
            return self._source_idp
        for record in self.records:
            if record.source_idp:
                return record.source_idp
        return None

    @property
    def idp(self) -> Optional[str]:
        """Alias for :attr:`source_idp` (the source-IdP column)."""
        return self.source_idp

    @property
    def source_idps(self) -> list:
        """All distinct source IdP entity ids that contributed values."""
        seen = []
        for record in self.records:
            source = record.source_idp
            if source and source not in seen:
                seen.append(source)
        if self._source_idp and self._source_idp not in seen:
            seen.insert(0, self._source_idp)
        return seen

    @property
    def is_conflict(self) -> bool:
        return bool(self.verdict and self.verdict.is_conflict)

    @property
    def conflict_sources(self) -> list:
        """Provenance of the values that lost the type adjudication."""
        if self.verdict is None or not self.verdict.conflicting_types:
            return []
        losing = set(self.verdict.conflicting_types)
        result = []
        for record in self.records:
            type_code = record.value_type.value if isinstance(record.value_type, ValueType) else str(record.value_type)
            if type_code in losing:
                result.append(record.as_dict())
        return result

    def as_dict(self) -> dict:
        """Return the four-column row as a plain dictionary."""
        return {
            "name": self.name,
            "canonical_name": self.canonical_name,
            "values": self.values,
            "source_idp": self.source_idp,
            "decision": self.verdict,
            # Explicit structural columns matching the task specification.
            "属性名": self.name,
            "取值列表": self.values,
            "来源 IdP": self.source_idp,
            "裁决结果": self.verdict,
            "records": [record.as_dict() for record in self.records],
            "source_idps": self.source_idps,
            "resolved_values": self.resolved_values,
            "conflict_sources": self.conflict_sources,
        }

    def __getitem__(self, key: str) -> Any:
        attr = _ROW_KEY_ALIASES.get(str(key))
        if attr is None:
            raise KeyError(key)
        return getattr(self, attr)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        return str(key) in _ROW_KEY_ALIASES

    def __repr__(self) -> str:
        return (
            f"AttributeMergeRow(name={self.name!r}, values={self.values!r}, "
            f"source_idp={self.source_idp!r}, decision={str(self.verdict) if self.verdict else None!r})"
        )


def adjudicate(
    name: str,
    records: Sequence[ValueRecord],
    *,
    precedence: Optional[Mapping[ValueType, int]] = None,
    case_variant: bool = False,
) -> Verdict:
    """Apply the deterministic merge/conflict rule to one name group.

    The conclusion is always a single :class:`Verdict`.  The winning type
    class is the one with the smallest precedence rank among the classes
    actually present; its records, in assertion order, become the resolved
    value list.
    """
    ranks = precedence or DEFAULT_TYPE_PRECEDENCE

    if not records:
        return Verdict(
            Decision.EMPTY,
            rule="empty_value_list",
            resolved_values=[],
            winning_type=None,
            conflicting_types=(),
            case_variant=case_variant,
        )

    distinct_types: list[ValueType] = []
    for record in records:
        if record.value_type not in distinct_types:
            distinct_types.append(record.value_type)

    winning_type = min(distinct_types, key=lambda item: ranks.get(item, 99))
    resolved = [record.value for record in records if record.value_type == winning_type]
    conflicting = [
        item.value if isinstance(item, ValueType) else str(item) for item in distinct_types if item != winning_type
    ]
    type_conflict = len(distinct_types) > 1
    only_empty_like = all(item in (ValueType.EMPTY, ValueType.NULL) for item in distinct_types)

    if only_empty_like:
        decision = Decision.EMPTY
        rule = "all_values_empty_or_null"
    elif type_conflict:
        decision = Decision.TYPE_CONFLICT_RESOLVED
        rule = f"type_precedence:{winning_type.value}"
        logger.info(
            "Attribute %r has conflicting value types %s; adjudicated to %s",
            name,
            [item.value for item in distinct_types],
            winning_type.value,
        )
    elif case_variant:
        decision = Decision.CASE_VARIANT_MERGED
        rule = "case_insensitive_name_merge"
    elif len(records) == 1:
        decision = Decision.SINGLE
        rule = "single_value"
    else:
        decision = Decision.MERGED
        rule = "same_name_same_type_multi_value"

    return Verdict(
        decision,
        rule=rule,
        resolved_values=resolved,
        winning_type=winning_type.value if isinstance(winning_type, ValueType) else str(winning_type),
        conflicting_types=conflicting,
        case_variant=case_variant,
    )


class AttributeMergeTable:
    """The ``attribute name - value list - source IdP - verdict`` table.

    Rows are kept in first-seen assertion order and grouped by the
    case-folded canonical local name, so a name always has exactly one row
    and one adjudication conclusion.
    """

    def __init__(
        self,
        *,
        source_idp: Optional[str] = None,
        precedence: Optional[Mapping[ValueType, int]] = None,
    ) -> None:
        self.source_idp = source_idp
        self.precedence = dict(precedence or DEFAULT_TYPE_PRECEDENCE)
        self.rows: list[AttributeMergeRow] = []
        self._by_canonical: dict[str, AttributeMergeRow] = {}
        self._order_counter = 0

    def add_occurrence(self, occurrence: AttributeOccurrence) -> AttributeMergeRow:
        """Record one converted ``<Attribute>`` occurrence and re-adjudicate."""
        canonical = canonical_name(occurrence.local_key)
        row = self._by_canonical.get(canonical)

        start_order = self._order_counter
        new_records = []
        xml_types = occurrence.xml_types or []
        for value_index, value in enumerate(occurrence.values):
            xml_type = xml_types[value_index] if value_index < len(xml_types) else None
            record = ValueRecord(
                value,
                classify_value(value),
                source_idp=occurrence.source_idp if occurrence.source_idp is not None else self.source_idp,
                attribute_name=occurrence.raw_name,
                friendly_name=occurrence.friendly_name,
                name_format=occurrence.name_format,
                occurrence=occurrence.occurrence,
                value_index=value_index,
                order=start_order + value_index,
                xml_type=xml_type,
            )
            new_records.append(record)
        self._order_counter += len(occurrence.values)

        raw_name = occurrence.raw_name if occurrence.raw_name is not None else occurrence.local_key

        if row is None:
            row = AttributeMergeRow(
                occurrence.local_key,
                new_records,
                canonical=canonical,
                source_idp=occurrence.source_idp or self.source_idp,
                raw_names=[raw_name],
                precedence=self.precedence,
            )
            self.rows.append(row)
            self._by_canonical[canonical] = row
        else:
            row.records.extend(new_records)
            if raw_name not in row.raw_names:
                row.raw_names.append(raw_name)
            row._dirty = True

        return row

    def finalize(self) -> "AttributeMergeTable":
        """Run adjudication once per row after ingestion is complete.

        Ingestion is O(number of values); adjudication is therefore also
        linear instead of re-running on every occurrence.
        """
        for row in self.rows:
            if row._dirty or row._verdict is None:
                row.refresh()
        return self

    def add(
        self,
        name: str,
        values: Sequence[Any],
        *,
        source_idp: Optional[str] = None,
        raw_name: Optional[str] = None,
        name_format: Optional[str] = None,
    ) -> AttributeMergeRow:
        """Convenience entry point for plain ``(name, values)`` inputs."""
        return self.add_occurrence(
            AttributeOccurrence(
                name,
                values,
                raw_name=raw_name or name,
                name_format=name_format,
                source_idp=source_idp if source_idp is not None else self.source_idp,
            )
        )

    def add_row(self, row: AttributeMergeRow) -> AttributeMergeRow:
        """Merge an externally built row into this table."""
        for record in row.records:
            self.add_occurrence(
                AttributeOccurrence(
                    row.name,
                    [record.value],
                    raw_name=record.attribute_name,
                    friendly_name=record.friendly_name,
                    name_format=record.name_format,
                    source_idp=record.source_idp,
                    occurrence=record.occurrence,
                    xml_types=[record.xml_type] if record.xml_type else [],
                )
            )
        return self.get(row.name) or row

    def extend(self, table: "AttributeMergeTable") -> "AttributeMergeTable":
        for row in table.rows:
            self.add_row(row)
        return self

    def get(self, name: Optional[str]) -> Optional[AttributeMergeRow]:
        if name is None:
            return None
        return self._by_canonical.get(canonical_name(name))

    def __getitem__(self, name: str) -> AttributeMergeRow:
        row = self.get(name)
        if row is None:
            raise KeyError(name)
        return row

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and canonical_name(name) in self._by_canonical

    def __iter__(self):
        return iter(self.rows)

    def __len__(self) -> int:
        return len(self.rows)

    @property
    def conflicts(self) -> list:
        self.finalize()
        return [row for row in self.rows if row.is_conflict]

    def to_ava(self) -> dict:
        """Return the compatible ``{local name: adjudicated values}`` map."""
        self.finalize()
        return {row.name: list(row.resolved_values) for row in self.rows}

    #: Alias for :meth:`to_ava`, emphasizing compatibility with the legacy
    #: ``list_to_local`` return shape.
    def as_ava(self) -> dict:
        return self.to_ava()

    def as_table(self) -> list:
        """Return the table as a list of four-column row dictionaries."""
        self.finalize()
        return [row.as_dict() for row in self.rows]

    def as_dicts(self) -> list:
        return self.as_table()

    def to_dict(self) -> dict:
        self.finalize()
        return {
            "source_idp": self.source_idp,
            "rows": self.as_table(),
            "ava": self.to_ava(),
            "conflicts": [row.name for row in self.conflicts],
        }

    def __repr__(self) -> str:
        return f"AttributeMergeTable(rows={len(self.rows)})"


# Common aliases for the table/row concepts.
MergeTable = AttributeMergeTable
ConflictTable = AttributeMergeTable
AttributeConflictTable = AttributeMergeTable
MergeRow = AttributeMergeRow
ConflictRecord = AttributeMergeRow
AttributeConflictRecord = AttributeMergeRow
AdjudicationResult = Verdict


def merge_values(
    name: str,
    values: Sequence[Any],
    *,
    source_idp: Optional[str] = None,
    raw_name: Optional[str] = None,
    table: Optional[AttributeMergeTable] = None,
) -> AttributeMergeRow:
    """Merge one attribute's value list and return its unique row verdict."""
    merge_table = table or AttributeMergeTable(source_idp=source_idp)
    return merge_table.add(name, values, source_idp=source_idp, raw_name=raw_name)


def merge_occurrences(
    occurrences: Iterable[AttributeOccurrence],
    *,
    source_idp: Optional[str] = None,
    table: Optional[AttributeMergeTable] = None,
) -> AttributeMergeTable:
    """Build an :class:`AttributeMergeTable` from converted occurrences."""
    merge_table = table or AttributeMergeTable(source_idp=source_idp)
    for occurrence in occurrences:
        merge_table.add_occurrence(occurrence)
    return merge_table


#: Descriptive alias for :func:`merge_values`.
merge_attribute_values = merge_values


def build_merge_table(acs, attrlist, allow_unknown_attributes=False, source_idp=None):
    """Build the merge table directly from SAML ``Attribute`` objects.

    Thin lazy wrapper around
    :func:`saml2.attribute_converter.build_attribute_merge_table`; the import
    is deferred to avoid an import cycle between the two modules.
    """
    from saml2.attribute_converter import build_attribute_merge_table

    return build_attribute_merge_table(
        acs,
        attrlist,
        allow_unknown_attributes=allow_unknown_attributes,
        source_idp=source_idp,
    )
