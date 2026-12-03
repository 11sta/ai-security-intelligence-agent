"""Copy a small, hash-verified set of already retained A evidence for isolated replay."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from pipeline.storage import EvidenceStore

ROOT = Path(__file__).resolve().parents[1]
HOST_PROJECT = ROOT.parents[1]
DEFAULT_KEV_RECEIPT = ROOT / "data/test-tmp/a11-chain-01/preflight.json"
SELECTIONS = {
    "cna": "data/pipeline-review/cve-local-20261012-02/selection.json",
    "nvd": "data/pipeline-review/nvd-local-20261013-01/selection.json",
}


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _write_new(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(payload)


def _load_selection(store: EvidenceStore, kind: str) -> tuple[bytes, dict[str, Any]]:
    relative = SELECTIONS[kind]
    path = HOST_PROJECT / relative
    payload = path.read_bytes()
    selection = json.loads(payload)
    accepted = selection.get("accepted")
    expected_ids = {"CVE-2025-29770", "CVE-2025-30165"}
    if not isinstance(accepted, list) or {row.get("id") for row in accepted} != expected_ids:
        raise ValueError(f"{kind} selection does not contain the expected retained CVE pair")
    for row in accepted:
        raw = store.read_raw(row["raw_relative"], row["sha256"])
        if kind == "cna":
            raw_id = json.loads(raw).get("cveMetadata", {}).get("cveId")
        else:
            raw_id = json.loads(raw).get("cve", {}).get("id")
            response_relative = row.get("response_raw_relative")
            response_sha256 = row.get("response_sha256")
            if not response_relative or not response_sha256:
                raise ValueError(f"{kind} row is missing its retained response evidence")
            response = json.loads(store.read_raw(response_relative, response_sha256))
            if response.get("vulnerabilities") != [json.loads(raw)]:
                raise ValueError(f"{kind} response wrapper does not contain exactly its retained CVE")
        if raw_id != row["id"]:
            raise ValueError(f"{kind} raw identity differs from its selection receipt")
    return payload, selection


def prepare_bundle(output: Path) -> dict[str, Any]:
    output = output.resolve()
    test_root = (ROOT / "data/test-tmp").resolve()
    if not output.is_relative_to(test_root):
        raise ValueError("bundle output must stay under this repository's data/test-tmp")
    if output.exists():
        raise FileExistsError(f"refusing to overwrite retained acceptance evidence: {output}")

    retained_store = EvidenceStore(HOST_PROJECT)
    manifest: dict[str, Any] = {
        "schema_version": "a-retained-replay-input-v1",
        "source_kind": "copied_existing_public_capture_evidence",
        "synthetic": False,
        "selections": {},
        "kev": {},
    }
    output.mkdir(parents=True)

    for kind in ("cna", "nvd"):
        selection_bytes, selection = _load_selection(retained_store, kind)
        _write_new(output / kind / "selection.json", selection_bytes)
        entries: list[dict[str, Any]] = []
        for row in selection["accepted"]:
            raw = retained_store.read_raw(row["raw_relative"], row["sha256"])
            raw_name = f"{row['sha256']}.json"
            _write_new(output / kind / "raw" / raw_name, raw)
            entry = {
                "id": row["id"],
                "sha256": row["sha256"],
                "raw_file": f"{kind}/raw/{raw_name}",
                "locator": row["locator"],
                "captured_at": row["captured_at"],
                "published_at": row.get("fact", {}).get("published_at"),
                "modified_at": row.get("fact", {}).get("modified_at"),
            }
            if kind == "nvd":
                response = retained_store.read_raw(row["response_raw_relative"], row["response_sha256"])
                response_name = f"{row['response_sha256']}.json"
                _write_new(output / kind / "responses" / response_name, response)
                entry["response_sha256"] = row["response_sha256"]
                entry["response_file"] = f"{kind}/responses/{response_name}"
            entries.append(entry)
        manifest["selections"][kind] = {
            "receipt_file": f"{kind}/selection.json",
            "receipt_sha256": _digest(selection_bytes),
            "original_receipt": SELECTIONS[kind],
            "entries": entries,
        }

    receipt_bytes = DEFAULT_KEV_RECEIPT.read_bytes()
    receipt = json.loads(receipt_bytes)
    kev_source = next(source for source in receipt["sources"] if source["code"] == "cisa_kev")
    kev_records = kev_source["records"]
    if len(kev_records) != 1 or kev_records[0]["status"] != "processed":
        raise ValueError("retained A11 receipt must identify one processed KEV snapshot")
    kev_record = kev_records[0]
    kev_path = Path(kev_record["raw"]).resolve()
    if not kev_path.is_relative_to(ROOT.resolve()):
        raise ValueError("KEV raw evidence path escapes the repository")
    kev_bytes = kev_path.read_bytes()
    if _digest(kev_bytes) != kev_record["sha256"]:
        raise ValueError("KEV raw evidence does not match the retained database receipt")
    kev_receipt_relative = "kev/a11-source-record-readback.json"
    kev_file_relative = "kev/catalog.json"
    _write_new(output / kev_receipt_relative, receipt_bytes)
    _write_new(output / kev_file_relative, kev_bytes)
    manifest["kev"] = {
        "receipt_file": kev_receipt_relative,
        "receipt_sha256": _digest(receipt_bytes),
        "record_id": kev_record["id"],
        "source_code": kev_source["code"],
        "native_id": kev_record["native_id"],
        "sha256": kev_record["sha256"],
        "raw_file": kev_file_relative,
        "locator": kev_record["locator"],
        "captured_at": kev_record["first_seen_at"],
        "parser_version": kev_record["parser"],
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False
    ).encode("utf-8")
    _write_new(output / "bundle-manifest.json", manifest_bytes)
    return {
        "output": str(output),
        "manifest_sha256": _digest(manifest_bytes),
        "cna_records": len(manifest["selections"]["cna"]["entries"]),
        "nvd_records": len(manifest["selections"]["nvd"]["entries"]),
        "kev_sha256": manifest["kev"]["sha256"],
        "synthetic": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare_bundle(args.output), ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
