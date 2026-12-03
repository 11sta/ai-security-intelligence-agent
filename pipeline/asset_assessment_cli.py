"""Offline inventory screening from hash-bound CNA bytes, with no database writes."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path

from pipeline.contracts import Evidence
from pipeline.enrich.asset_match import AssetIdentity, IdentityMapping, assess_asset
from pipeline.enrich.cve import parse_cna
from pipeline.enrich.resolver import FactAssertion


def assess_inventory(
    raw: bytes,
    evidence: Evidence,
    inventory: str,
    *,
    identity_mappings: tuple[IdentityMapping, ...] = (),
) -> dict[str, object]:
    if len(raw) > 6_000_000 or len(inventory.encode("utf-8")) > 2_000_000:
        raise ValueError("bounded CNA and inventory inputs required")
    if hashlib.sha256(raw).hexdigest() != evidence.raw_sha256:
        raise ValueError("CNA raw hash mismatch")
    assertion = FactAssertion(fact=parse_cna(raw), evidence=evidence)
    reader = csv.DictReader(io.StringIO(inventory))
    if reader.fieldnames is not None and len(set(reader.fieldnames)) != len(reader.fieldnames):
        raise ValueError("duplicate inventory column")
    if not {"id", "vendor", "product", "version"} <= set(reader.fieldnames or []):
        raise ValueError("inventory requires id/vendor/product/version columns")
    assets: list[AssetIdentity] = []
    seen: set[str] = set()
    for row in reader:
        if len(assets) >= 10_000:
            raise ValueError("inventory row budget exceeded")
        asset = AssetIdentity.model_validate(
            {key: row[key] for key in ("id", "vendor", "product", "version")}
        )
        if asset.id in seen:
            raise ValueError("duplicate inventory asset ID")
        seen.add(asset.id)
        assets.append(asset)
    if not assets:
        raise ValueError("inventory must not be empty")
    return {
        "schema": "cna-asset-assessment-v1",
        "cve_id": assertion.fact.cve_id,
        "inventory_sha256": hashlib.sha256(inventory.encode("utf-8")).hexdigest(),
        "database_written": False,
        "network_used": False,
        "results": [
            assess_asset(
                asset, assertion.fact.cve_id, (assertion,), identity_mappings=identity_mappings
            ).model_dump(mode="json")
            for asset in assets
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cna-raw", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--assets-csv", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--identity-map", type=Path, help="Operator-confirmed JSON list; not inferred from CSV"
    )
    args = parser.parse_args()
    for path, maximum in ((args.cna_raw, 6_000_000), (args.evidence, 16_000), (args.assets_csv, 2_000_000)):
        if not path.is_file() or path.stat().st_size > maximum:
            parser.error("input is not a bounded local file")
    evidence = Evidence.model_validate_json(args.evidence.read_bytes())
    if evidence.parser_version != "pipeline-cna-asset-v1":
        parser.error("evidence must declare pipeline-cna-asset-v1")
    mappings: tuple[IdentityMapping, ...] = ()
    if args.identity_map:
        if not args.identity_map.is_file() or args.identity_map.stat().st_size > 16_000:
            parser.error("identity mapping must be a bounded local file")
        raw_mappings = json.loads(args.identity_map.read_bytes())
        if not isinstance(raw_mappings, list) or len(raw_mappings) > 100:
            parser.error("bounded operator mapping list required")
        mappings = tuple(IdentityMapping.model_validate(item) for item in raw_mappings)
    inventory_bytes = args.assets_csv.read_bytes()
    report = assess_inventory(
        args.cna_raw.read_bytes(),
        evidence,
        inventory_bytes.decode("utf-8-sig"),
        identity_mappings=mappings,
    )
    report["inventory_file_sha256"] = hashlib.sha256(inventory_bytes).hexdigest()
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
