"""Parsers for untrusted YAML, JSON, TOML and XML that fail with one exception type."""

from __future__ import annotations

import json
import tomllib
from typing import Any
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

import yaml

MAX_MERGED_KEYS = 10_000
MAX_XML_DEPTH = 200


class Malformed(ValueError):
    pass


Base: Any = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class Loader(Base):
    def flatten_mapping(self, node: Any) -> None:
        """In older PyYAML versions nested `<<: [*a, *a]` merges copy keys exponentially, so set a limit."""
        super().flatten_mapping(node)
        if len(node.value) > MAX_MERGED_KEYS:
            raise yaml.YAMLError("too many merged keys")


def load_yaml(text: str) -> list[Any]:
    """Every document in the file."""
    try:
        return list(yaml.load_all(text, Loader=Loader))
    except (yaml.YAMLError, ValueError, TypeError, RecursionError, OverflowError) as error:
        raise Malformed("not valid YAML") from error


def load_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as error:
        raise Malformed("not valid JSON") from error


def load_toml(text: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError) as error:
        raise Malformed("not valid TOML") from error


def load_xml(data: bytes) -> Element:
    """Parse without namespaces. Any DTD is refused, which rules out entity expansion and external entities."""
    builder = TreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")
    depth = 0

    def refuse(*_: Any) -> int:
        raise Malformed("XML with a DTD is not accepted")

    def local(name: str) -> str:
        return name.rpartition("}")[2]

    def start(name: str, attributes: dict[str, str]) -> None:
        nonlocal depth
        depth += 1
        if depth > MAX_XML_DEPTH:
            raise Malformed("XML is nested too deeply")
        builder.start(local(name), {local(key): value for key, value in attributes.items()})

    def end(name: str) -> None:
        nonlocal depth
        depth -= 1
        builder.end(local(name))

    parser.StartDoctypeDeclHandler = refuse
    parser.EntityDeclHandler = refuse
    parser.ExternalEntityRefHandler = refuse
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    try:
        parser.Parse(data, True)
        return builder.close()
    except (expat.ExpatError, ValueError, LookupError, AssertionError) as error:
        raise error if isinstance(error, Malformed) else Malformed("not valid XML") from error


def mapping(value: Any) -> dict[str, Any]:
    """The value if it is a mapping, with non-string keys dropped; otherwise an empty one."""
    return {key: item for key, item in value.items() if isinstance(key, str)} if isinstance(value, dict) else {}


def items(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [item for item in items(value) if isinstance(item, str)]

