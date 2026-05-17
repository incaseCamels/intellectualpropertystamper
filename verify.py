import json
import subprocess
import tempfile
from pathlib import Path

from hashing import sha256_file, sha256_hex_to_base64
from manifest import manifest_canonical_hash, manifest_canonical_bytes_for_signing
from s3_upload import make_s3_client


def verify_tsr_contains_hash(
    tsr_path: Path,
    expected_sha256: str,
    openssl_path: str = r"C:\OpenSSL-Win64\bin\openssl.exe",
) -> None:
    result = subprocess.run(
        [
            openssl_path,
            "ts",
            "-reply",
            "-in",
            str(tsr_path),
            "-text",
        ],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(f"OpenSSL TSR verification failed:\n{result.stderr}")

    message_hex_parts = []

    for line in result.stdout.splitlines():
        if " - " not in line:
            continue

        right_side = line.split(" - ", 1)[1]
        hex_part = right_side[:48]

        for token in hex_part.replace("-", " ").split():
            if len(token) == 2:
                try:
                    int(token, 16)
                    message_hex_parts.append(token.lower())
                except ValueError:
                    pass

    message_hash = "".join(message_hex_parts)

    if expected_sha256.lower() != message_hash:
        raise RuntimeError(
            f"TSA receipt does not contain expected SHA256 imprint. "
            f"Expected={expected_sha256.lower()} Actual={message_hash}"
        )

    print("TSA receipt contains expected SHA256 imprint.")


def download_object(
    s3,
    bucket: str,
    key: str,
    output_path: Path,
    version_id: str | None = None,
) -> None:
    extra_args = {}

    if version_id:
        extra_args["VersionId"] = version_id

    if extra_args:
        s3.download_file(bucket, key, str(output_path), ExtraArgs=extra_args)
    else:
        s3.download_file(bucket, key, str(output_path))


def get_record_key(manifest: dict, label: str, fallback_key: str) -> str:
    record = manifest.get("s3_objects", {}).get(label)

    if isinstance(record, dict) and record.get("key"):
        return record["key"]

    return fallback_key


def get_record_version_id(manifest: dict, label: str) -> str | None:
    record = manifest.get("s3_objects", {}).get(label)

    if isinstance(record, dict):
        return record.get("version_id")

    return None


def verify_s3_record_checksum(
    s3,
    bucket: str,
    key: str,
    expected_sha256_hex: str,
    version_id: str | None = None,
) -> None:
    kwargs = {
        "Bucket": bucket,
        "Key": key,
        "ChecksumMode": "ENABLED",
    }

    if version_id:
        kwargs["VersionId"] = version_id

    head = s3.head_object(**kwargs)

    expected_b64 = sha256_hex_to_base64(expected_sha256_hex)
    actual_b64 = head.get("ChecksumSHA256")
    metadata_hash = head.get("Metadata", {}).get("original-sha256")

    if actual_b64 == expected_b64:
        return

    if metadata_hash and metadata_hash.lower() == expected_sha256_hex.lower():
        print(f"WARNING: metadata hash matches but native S3 checksum missing/mismatch for {key}")
        return

    raise RuntimeError(
        f"S3 checksum mismatch for {key}: expected={expected_b64} actual={actual_b64}"
    )


def verify_manifest_integrity(
    manifest: dict,
    expected_sha256: str,
    bucket: str,
    key: str,
) -> None:
    manifest_sha256 = manifest.get("sha256")
    if not manifest_sha256:
        raise RuntimeError("Manifest missing required field: sha256")

    if manifest_sha256.lower() != expected_sha256.lower():
        raise RuntimeError(
            f"Manifest SHA256 mismatch: manifest={manifest_sha256.lower()} actual={expected_sha256.lower()}"
        )

    manifest_bucket = manifest.get("s3_bucket")
    if manifest_bucket != bucket:
        raise RuntimeError(
            f"Manifest bucket mismatch: manifest={manifest_bucket} expected={bucket}"
        )

    s3_objects = manifest.get("s3_objects")
    if not isinstance(s3_objects, dict):
        raise RuntimeError("Manifest missing or invalid s3_objects")

    file_record = s3_objects.get("file")
    if isinstance(file_record, dict):
        manifest_key = file_record.get("key")
        if manifest_key is not None and manifest_key != key:
            raise RuntimeError(
                f"Manifest file key mismatch: manifest={manifest_key} expected={key}"
            )

    for label, record in s3_objects.items():
        if not isinstance(record, dict):
            raise RuntimeError(f"Manifest s3_objects.{label} is not an object")

        if "verified" in record and record["verified"] is not True:
            raise RuntimeError(f"Manifest s3_objects.{label}.verified is not true")

    integrity = manifest.get("manifest_integrity")
    if not isinstance(integrity, dict):
        raise RuntimeError("Manifest missing required field: manifest_integrity")

    algorithm = integrity.get("algorithm")
    if algorithm != "SHA256":
        raise RuntimeError(f"Unsupported manifest integrity algorithm: {algorithm}")

    expected_manifest_hash = integrity.get("manifest_sha256")
    if not expected_manifest_hash:
        raise RuntimeError("Manifest integrity block missing manifest_sha256")

    actual_manifest_hash = manifest_canonical_hash(manifest)

    if actual_manifest_hash.lower() != expected_manifest_hash.lower():
        raise RuntimeError(
            f"Manifest canonical hash mismatch: expected={expected_manifest_hash.lower()} actual={actual_manifest_hash.lower()}"
        )

    print("Manifest canonical hash verified.")
    print("Manifest integrity verified.")


def verify_direct_file_signature(
    s3,
    bucket: str,
    manifest: dict,
    base_key: str,
    file_path: Path,
    tmp_dir: Path,
    openssl_path: str = r"C:\OpenSSL-Win64\bin\openssl.exe",
) -> None:
    signature_info = manifest.get("file_signature")

    if not isinstance(signature_info, dict):
        print("No direct file signature declared; skipping direct file signature verification.")
        return

    sig_key = signature_info.get("signature_key") or get_record_key(
        manifest,
        "file_signature",
        base_key + ".sig",
    )

    pub_key = signature_info.get("public_key") or get_record_key(
        manifest,
        "file_public_key",
        base_key + ".pub.pem",
    )

    sig_tsr_key = signature_info.get("signature_tsr_key") or get_record_key(
        manifest,
        "file_signature_tsr",
        base_key + ".sig.tsr",
    )

    sig_path = tmp_dir / "evidence_file.sig"
    pub_path = tmp_dir / "evidence_file.pub.pem"
    sig_tsr_path = tmp_dir / "evidence_file.sig.tsr"

    download_object(
        s3,
        bucket,
        sig_key,
        sig_path,
        get_record_version_id(manifest, "file_signature"),
    )

    download_object(
        s3,
        bucket,
        pub_key,
        pub_path,
        get_record_version_id(manifest, "file_public_key"),
    )

    download_object(
        s3,
        bucket,
        sig_tsr_key,
        sig_tsr_path,
        get_record_version_id(manifest, "file_signature_tsr"),
    )

    result = subprocess.run(
        [
            openssl_path,
            "dgst",
            "-sha256",
            "-verify",
            str(pub_path),
            "-signature",
            str(sig_path),
            str(file_path),
        ],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Direct file signature verification failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )

    print("Direct file signature verified.")

    sig_hash = sha256_file(sig_path)

    verify_s3_record_checksum(
        s3=s3,
        bucket=bucket,
        key=sig_key,
        expected_sha256_hex=sig_hash,
        version_id=get_record_version_id(manifest, "file_signature"),
    )

    verify_tsr_contains_hash(
        tsr_path=sig_tsr_path,
        expected_sha256=sig_hash,
        openssl_path=openssl_path,
    )

    print("Direct file signature TSA verified.")


def verify_manifest_signature(
    s3,
    bucket: str,
    manifest: dict,
    base_key: str,
    tmp_dir: Path,
    openssl_path: str = r"C:\OpenSSL-Win64\bin\openssl.exe",
) -> None:
    signature_info = manifest.get("manifest_signature")

    if not isinstance(signature_info, dict):
        print("No manifest signature declared; skipping detached signature verification.")
        return

    sig_key = signature_info.get("signature_key") or get_record_key(
        manifest,
        "manifest_signature",
        base_key + ".manifest.sig",
    )

    pub_key = signature_info.get("public_key") or get_record_key(
        manifest,
        "manifest_public_key",
        base_key + ".manifest.pub.pem",
    )

    sig_tsr_key = signature_info.get("signature_tsr_key") or get_record_key(
        manifest,
        "manifest_signature_tsr",
        base_key + ".manifest.sig.tsr",
    )

    sig_path = tmp_dir / "evidence_file.manifest.sig"
    pub_path = tmp_dir / "evidence_file.manifest.pub.pem"
    sig_tsr_path = tmp_dir / "evidence_file.manifest.sig.tsr"
    canonical_path = tmp_dir / "evidence_file.manifest.canonical.json"

    download_object(
        s3,
        bucket,
        sig_key,
        sig_path,
        get_record_version_id(manifest, "manifest_signature"),
    )

    download_object(
        s3,
        bucket,
        pub_key,
        pub_path,
        get_record_version_id(manifest, "manifest_public_key"),
    )

    download_object(
        s3,
        bucket,
        sig_tsr_key,
        sig_tsr_path,
        get_record_version_id(manifest, "manifest_signature_tsr"),
    )

    canonical_path.write_bytes(manifest_canonical_bytes_for_signing(manifest))

    result = subprocess.run(
        [
            openssl_path,
            "dgst",
            "-sha256",
            "-verify",
            str(pub_path),
            "-signature",
            str(sig_path),
            str(canonical_path),
        ],
        capture_output=True,
        text=True,
    )

    if result.returncode != 0:
        raise RuntimeError(
            f"Manifest signature verification failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )

    print("Detached manifest signature verified.")

    sig_hash = sha256_file(sig_path)

    verify_s3_record_checksum(
        s3=s3,
        bucket=bucket,
        key=sig_key,
        expected_sha256_hex=sig_hash,
        version_id=get_record_version_id(manifest, "manifest_signature"),
    )

    verify_tsr_contains_hash(
        tsr_path=sig_tsr_path,
        expected_sha256=sig_hash,
        openssl_path=openssl_path,
    )

    print("Manifest signature TSA verified.")


def verify_s3_bundle(
    bucket: str,
    key: str,
    profile: str | None = None,
    region: str | None = None,
) -> None:
    s3 = make_s3_client(profile, region)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        file_path = tmp_dir / "evidence_file"
        sha_path = tmp_dir / "evidence_file.sha256"
        tsr_path = tmp_dir / "evidence_file.tsr"
        manifest_path = tmp_dir / "evidence_file.manifest.json"

        manifest_key = key + ".manifest.json"

        download_object(s3, bucket, manifest_key, manifest_path)

        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise RuntimeError(f"Manifest JSON is invalid: {e}")

        file_key = get_record_key(manifest, "file", key)
        sha_key = get_record_key(manifest, "sha256", key + ".sha256")
        tsr_key = get_record_key(manifest, "tsr", key + ".tsr")

        file_version_id = get_record_version_id(manifest, "file")
        sha_version_id = get_record_version_id(manifest, "sha256")
        tsr_version_id = get_record_version_id(manifest, "tsr")

        download_object(s3, bucket, file_key, file_path, file_version_id)
        download_object(s3, bucket, sha_key, sha_path, sha_version_id)
        download_object(s3, bucket, tsr_key, tsr_path, tsr_version_id)

        actual_hash = sha256_file(file_path)
        sidecar_text = sha_path.read_text(encoding="utf-8", errors="replace")

        if actual_hash.lower() not in sidecar_text.lower():
            raise RuntimeError("File hash does not match SHA256 sidecar")

        verify_s3_record_checksum(
            s3=s3,
            bucket=bucket,
            key=file_key,
            expected_sha256_hex=actual_hash,
            version_id=file_version_id,
        )

        if file_version_id:
            print(f"Exact file VersionId verified: {file_version_id}")
        else:
            print("WARNING: Manifest has no file VersionId; verified latest object only.")

        verify_manifest_integrity(
            manifest=manifest,
            expected_sha256=actual_hash,
            bucket=bucket,
            key=key,
        )

        verify_tsr_contains_hash(
            tsr_path=tsr_path,
            expected_sha256=actual_hash,
        )

        verify_direct_file_signature(
            s3=s3,
            bucket=bucket,
            manifest=manifest,
            base_key=key,
            file_path=file_path,
            tmp_dir=tmp_dir,
        )

        verify_manifest_signature(
            s3=s3,
            bucket=bucket,
            manifest=manifest,
            base_key=key,
            tmp_dir=tmp_dir,
        )

        print("Bundle verified.")
        print(f"S3 object: s3://{bucket}/{key}")
        print(f"SHA-256: {actual_hash}")
        print(f"Downloaded TSR: {tsr_path}")
        print(f"Downloaded manifest: {manifest_path}")

