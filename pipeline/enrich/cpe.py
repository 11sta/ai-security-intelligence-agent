"""Conservative validation for CPE 2.3 formatted-string bindings.

This module validates the identifier syntax only. It intentionally does not
evaluate applicability expressions or infer a product/version from a CPE.
"""

from __future__ import annotations

import re
from typing import Literal

from pydantic import Field, model_validator

from pipeline.contracts import FactModel

_PREFIX = "cpe:2.3:"
_MAX_LENGTH = 2048
CNA_CPE_PROJECTION_PARSER = "pipeline-cna-cpe-v3"
CNA_CPE_URI_PROJECTION_PARSER = "pipeline-cna-cpe-uri-v4"
# CPE 2.3 branch of fixed CVE schema v5.1.0 definitions.product.cpes.
_ATOM = r"(?:[a-zA-Z0-9\-._]|\\[\\*?!\"#$%&'()+,/:;<=>@\[\]\^`{|}~])"
_VALUE = rf"(?:(?:\?*|\*?){_ATOM}+(?:\?*|\*?)|[*\-])"
_LANGUAGE = r"(?:[a-zA-Z]{2,3}(?:-(?:[a-zA-Z]{2}|[0-9]{3}))?|[*\-])"
_BINDING = re.compile(rf"cpe:2\.3:[aho*\-](?::{_VALUE}){{5}}:{_LANGUAGE}(?::{_VALUE}){{4}}")


def validate_cpe(value: object) -> str:
    """Return a validated CPE 2.3 formatted string without normalizing it."""
    if not isinstance(value, str):
        raise TypeError("CPE criteria must be text")
    if not value or len(value) > _MAX_LENGTH:
        raise ValueError("invalid CPE length")
    if value != value.strip() or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("CPE contains whitespace or control characters")
    if not value.startswith(_PREFIX):
        raise ValueError("unsupported CPE binding; expected CPE 2.3 formatted string")
    if _BINDING.fullmatch(value) is None:
        raise ValueError("invalid CPE 2.3 formatted-string binding")
    return value


def validate_cpes(values: tuple[str, ...]) -> None:
    if not isinstance(values, tuple):
        raise TypeError("CPE matches must be a tuple")
    if len(values) > 1000:
        raise ValueError("CPE match budget exceeded")
    for value in values:
        validate_cpe(value)


def _uri_component(value: str) -> str:
    """NIST IR 7695 6.1.3/6.2: preserve logical and escaped characters.

    Conservative convertible subset: printable encoded punctuation and the
    specified %01/%02 wildcards. Other legacy encodings fail explicitly.
    """
    if value in {"", "-"}:
        return "*" if value == "" else "-"
    output = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "%":
            token = value[index + 1 : index + 3]
            if len(token) != 2 or re.fullmatch(r"[0-9a-fA-F]{2}", token) is None:
                raise ValueError("invalid CPE URI percent encoding")
            number = int(token, 16)
            if number in {1, 2}:
                output.append("?" if number == 1 else "*")
            elif number in {
                0x21,
                0x22,
                0x23,
                0x24,
                0x25,
                0x26,
                0x27,
                0x28,
                0x29,
                0x2A,
                0x2B,
                0x2C,
                0x2F,
                0x3A,
                0x3B,
                0x3C,
                0x3D,
                0x3E,
                0x3F,
                0x40,
                0x5B,
                0x5C,
                0x5D,
                0x5E,
                0x60,
                0x7B,
                0x7C,
                0x7D,
                0x7E,
            }:
                output.append("\\" + chr(number))
            else:
                raise ValueError("unsupported CPE URI encoded character")
            index += 3
            continue
        if re.fullmatch(r"[a-zA-Z0-9._-]", char):
            output.append(char)
        elif char == "~":
            output.append(r"\~")
        else:
            raise ValueError("invalid CPE URI component")
        index += 1
    result = "".join(output)
    if re.fullmatch(r"[*?]+", result):
        raise ValueError("CPE URI wildcard-only string is not logical ANY")
    return result


def uri_to_formatted(value: object) -> str:
    """Explicit derived binding only; never replace the retained URI/raw bytes.

    https://nvlpubs.nist.gov/nistpubs/legacy/ir/nistir7695.pdf sections 6.1/6.2.
    Does not implement name matching, applicability or dictionary verification.
    """
    if not isinstance(value, str):
        raise TypeError("CPE URI must be text")
    if not value.startswith("cpe:/") or len(value) > _MAX_LENGTH:
        raise ValueError("bounded CPE URI required")
    parts = value[5:].split(":")
    if len(parts) > 7 or parts[0] not in {"", "a", "h", "o"}:
        raise ValueError("invalid CPE URI components")
    parts.extend([""] * (7 - len(parts)))
    edition = parts[5]
    extended = [""] * 4
    if edition.startswith("~"):
        packed = edition.split("~")
        if len(packed) != 6:
            raise ValueError("invalid CPE URI packed edition")
        parts[5], *extended = packed[1:]
    converted = [_uri_component(part) for part in [*parts, *extended]]
    # The existing strict formatted-string validator remains the final boundary.
    return validate_cpe("cpe:2.3:" + ":".join(converted))


class CnaCpeUriDeclaration(FactModel):
    affected_index: int = Field(ge=0)
    cpe_index: int = Field(ge=0)
    uri: str = Field(min_length=5, max_length=2048)
    formatted_string: str = Field(min_length=1, max_length=2048)
    method: Literal["nist-ir7695-uri-binding-v1"] = "nist-ir7695-uri-binding-v1"

    @model_validator(mode="after")
    def exact_derivation(self) -> CnaCpeUriDeclaration:
        if uri_to_formatted(self.uri) != self.formatted_string:
            raise ValueError("CNA CPE derived binding differs from original URI")
        return self
