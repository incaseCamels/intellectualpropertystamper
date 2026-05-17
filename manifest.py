import json
import copy
import hashlib
from datetime import datetime, timezone
from pathlib import Path


SELF_REFERENTIAL_S3_OBJECTS = {
    "manifest",
    "manifest_signature",
    "manifest_public_key",
    "manifest_signature_tsq",
    "manifest_signature_tsr",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, data: dict | list) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def canonical_json_bytes(data: dict) -> bytes:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def normalized_manifest_for_integrity(manifest: dict) -> dict:
    manifest_copy = copy.deepcopy(manifest)

    manifest_copy.pop("manifest_integrity", None)
    manifest_copy.pop("manifest_signature", None)

    s3_objects = manifest_copy.get("s3_objects")
    if isinstance(s3_objects, dict):
        for key in SELF_REFERENTIAL_S3_OBJECTS:
            s3_objects.pop(key, None)

    return manifest_copy


def manifest_canonical_hash(manifest: dict) -> str:
    return hashlib.sha256(
        canonical_json_bytes(normalized_manifest_for_integrity(manifest))
    ).hexdigest()


def manifest_canonical_bytes_for_signing(manifest: dict) -> bytes:
    return canonical_json_bytes(normalized_manifest_for_integrity(manifest))


def attach_manifest_integrity(manifest: dict) -> dict:
    manifest["manifest_integrity"] = {
        "algorithm": "SHA256",
        "canonicalization": "json.dumps(sort_keys=True,separators=(',', ':'),ensure_ascii=False), excluding manifest_integrity, manifest_signature, and self-referential signature/manifest S3 objects",
        "manifest_sha256": manifest_canonical_hash(manifest),
    }
    return manifest


def build_base_manifest(
    file_path: Path,
    relative_path: str,
    sha256_hex: str,
    bucket: str,
    tsa_url: str,
    created_utc: str,
) -> dict:
    return {
        "event_type": "file_witness_uploaded",
        "created_utc": created_utc,
        "source_file": str(file_path),
        "relative_path": relative_path,
        "sha256": sha256_hex,
        "tsa_authority": tsa_url,
        "s3_bucket": bucket,
        "s3_objects": {},
    }
