from pathlib import Path
import subprocess

import boto3

from hashing import sha256_file, sha256_hex_to_base64, s3_object_matches_hash
from manifest import (
    build_base_manifest,
    utc_now,
    write_json,
    attach_manifest_integrity,
    manifest_canonical_bytes_for_signing,
)
from tsa import create_tsa_files, DIGICERT_TSA_URL


def should_skip(path: Path, witness_dir: Path) -> bool:
    if witness_dir in path.parents:
        return True

    if "keys" in path.parts:
        return True

    if "__pycache__" in path.parts:
        return True

    if path.suffix == ".pyc":
        return True

    skip_suffixes = {
        ".sha256",
        ".tsq",
        ".tsr",
        ".manifest.json",
        ".manifest.sig",
        ".manifest.pub.pem",
        ".manifest.sig.tsq",
        ".manifest.sig.tsr",
        ".manifest.canonical.json",
        ".sig",
        ".sig.tsq",
        ".sig.tsr",
        ".pub.pem",
    }

    return any(str(path).endswith(s) for s in skip_suffixes)


def make_s3_client(profile: str | None, region: str | None):
    session_kwargs = {}

    if profile:
        session_kwargs["profile_name"] = profile

    if region:
        session_kwargs["region_name"] = region

    session = boto3.Session(**session_kwargs)
    return session.client("s3")


def upload_with_checksum(s3, bucket: str, key: str, path: Path, metadata: dict) -> dict:
    local_sha256_hex = sha256_file(path)
    local_sha256_b64 = sha256_hex_to_base64(local_sha256_hex)

    if s3_object_matches_hash(s3, bucket, key, local_sha256_hex):
        print(f"Already uploaded and verified, skipping: s3://{bucket}/{key}")

        head = s3.head_object(
            Bucket=bucket,
            Key=key,
            ChecksumMode="ENABLED",
        )

        return {
            "key": key,
            "local_sha256_hex": local_sha256_hex,
            "local_sha256_base64": local_sha256_b64,
            "s3_checksum_sha256": head.get("ChecksumSHA256"),
            "s3_metadata": head.get("Metadata", {}),
            "version_id": head.get("VersionId"),
            "skipped": True,
            "verified": True,
        }

    data = path.read_bytes()

    s3.put_object(
        Bucket=bucket,
        Key=key,
        Body=data,
        Metadata={k: str(v) for k, v in metadata.items()},
        ChecksumSHA256=local_sha256_b64,
    )

    head = s3.head_object(
        Bucket=bucket,
        Key=key,
        ChecksumMode="ENABLED",
    )

    cloud_checksum = head.get("ChecksumSHA256")

    if cloud_checksum != local_sha256_b64:
        raise RuntimeError(
            f"S3 checksum mismatch for {key}: local={local_sha256_b64}, cloud={cloud_checksum}"
        )

    return {
        "key": key,
        "local_sha256_hex": local_sha256_hex,
        "local_sha256_base64": local_sha256_b64,
        "s3_checksum_sha256": cloud_checksum,
        "s3_metadata": head.get("Metadata", {}),
        "version_id": head.get("VersionId"),
        "skipped": False,
        "verified": True,
    }


def verify_download_hash(s3, bucket: str, key: str, expected_sha256: str, temp_path: Path) -> None:
    s3.download_file(bucket, key, str(temp_path))
    actual = sha256_file(temp_path)

    if actual.lower() != expected_sha256.lower():
        raise RuntimeError(
            f"Downloaded hash mismatch for {key}: expected={expected_sha256}, actual={actual}"
        )

    temp_path.unlink(missing_ok=True)


def sign_file(
    file_path: Path,
    signature_path: Path,
    public_key_path: Path,
    signing_key_path: Path,
    openssl_path: str,
) -> None:
    subprocess.run(
        [
            openssl_path,
            "dgst",
            "-sha256",
            "-sign",
            str(signing_key_path),
            "-out",
            str(signature_path),
            str(file_path),
        ],
        check=True,
    )

    subprocess.run(
        [
            openssl_path,
            "pkey",
            "-in",
            str(signing_key_path),
            "-pubout",
            "-out",
            str(public_key_path),
        ],
        check=True,
    )


def sign_manifest(
    manifest: dict,
    canonical_path: Path,
    signature_path: Path,
    public_key_path: Path,
    signing_key_path: Path,
    openssl_path: str,
) -> None:
    canonical_path.write_bytes(manifest_canonical_bytes_for_signing(manifest))

    subprocess.run(
        [
            openssl_path,
            "dgst",
            "-sha256",
            "-sign",
            str(signing_key_path),
            "-out",
            str(signature_path),
            str(canonical_path),
        ],
        check=True,
    )

    subprocess.run(
        [
            openssl_path,
            "pkey",
            "-in",
            str(signing_key_path),
            "-pubout",
            "-out",
            str(public_key_path),
        ],
        check=True,
    )


def process_folder(
    folder: Path,
    bucket: str,
    prefix: str,
    profile: str | None,
    region: str | None,
    openssl_path: str,
    tsa_url: str = DIGICERT_TSA_URL,
    verify_download: bool = False,
    signing_key: str | None = None,
) -> None:
    s3 = make_s3_client(profile, region)

    folder = folder.resolve()
    witness_dir = folder / ".witness_s3"
    witness_dir.mkdir(exist_ok=True)

    signing_key_path = Path(signing_key).resolve() if signing_key else None

    manifest_records = []

    scanned_files = 0
    skipped_existing = 0
    uploaded_new_or_changed = 0

    for file_path in folder.rglob("*"):
        if not file_path.is_file():
            continue

        if should_skip(file_path, witness_dir):
            continue

        rel = file_path.relative_to(folder)
        rel_s3 = str(rel).replace("\\", "/")
        safe_rel_name = str(rel).replace("\\", "__").replace("/", "__")

        scanned_files += 1

        print(f"\nProcessing: {rel_s3}")

        file_sha256 = sha256_file(file_path)
        base_key = "/".join(x for x in [prefix.strip("/"), rel_s3] if x)

        if s3_object_matches_hash(s3, bucket, base_key, file_sha256):
            skipped_existing += 1
            print(f"Existing file already verified in S3, skipping full bundle: s3://{bucket}/{base_key}")
            continue

        created_utc = utc_now()

        sha_path = witness_dir / f"{safe_rel_name}.sha256"
        tsq_path = witness_dir / f"{safe_rel_name}.tsq"
        tsr_path = witness_dir / f"{safe_rel_name}.tsr"
        manifest_path = witness_dir / f"{safe_rel_name}.manifest.json"
        manifest_canonical_path = witness_dir / f"{safe_rel_name}.manifest.canonical.json"
        manifest_sig_path = witness_dir / f"{safe_rel_name}.manifest.sig"
        manifest_pub_path = witness_dir / f"{safe_rel_name}.manifest.pub.pem"
        manifest_sig_tsq_path = witness_dir / f"{safe_rel_name}.manifest.sig.tsq"
        manifest_sig_tsr_path = witness_dir / f"{safe_rel_name}.manifest.sig.tsr"

        file_sig_path = witness_dir / f"{safe_rel_name}.sig"
        file_pub_path = witness_dir / f"{safe_rel_name}.pub.pem"
        file_sig_tsq_path = witness_dir / f"{safe_rel_name}.sig.tsq"
        file_sig_tsr_path = witness_dir / f"{safe_rel_name}.sig.tsr"

        sha_path.write_text(f"{file_sha256}  {file_path.name}\n", encoding="utf-8")

        create_tsa_files(
            file_path=file_path,
            tsq_path=tsq_path,
            tsr_path=tsr_path,
            openssl_path=openssl_path,
            tsa_url=tsa_url,
        )

        common_metadata = {
            "original-relative-path": rel_s3,
            "original-sha256": file_sha256,
            "tsa-authority": tsa_url,
            "created-utc": created_utc,
        }

        manifest = build_base_manifest(
            file_path=file_path,
            relative_path=rel_s3,
            sha256_hex=file_sha256,
            bucket=bucket,
            tsa_url=tsa_url,
            created_utc=created_utc,
        )

        uploads = [
            ("file", file_path, base_key),
            ("sha256", sha_path, base_key + ".sha256"),
            ("tsq", tsq_path, base_key + ".tsq"),
            ("tsr", tsr_path, base_key + ".tsr"),
        ]

        for label, local_path, key in uploads:
            result = upload_with_checksum(
                s3=s3,
                bucket=bucket,
                key=key,
                path=local_path,
                metadata={
                    **common_metadata,
                    "artifact-type": label,
                },
            )

            manifest["s3_objects"][label] = result

            if label == "file" and verify_download:
                temp_download = witness_dir / f"{safe_rel_name}.download-check"
                verify_download_hash(s3, bucket, key, file_sha256, temp_download)

        if signing_key_path:
            sign_file(
                file_path=file_path,
                signature_path=file_sig_path,
                public_key_path=file_pub_path,
                signing_key_path=signing_key_path,
                openssl_path=openssl_path,
            )

            create_tsa_files(
                file_path=file_sig_path,
                tsq_path=file_sig_tsq_path,
                tsr_path=file_sig_tsr_path,
                openssl_path=openssl_path,
                tsa_url=tsa_url,
            )

            file_signature_uploads = [
                ("file_signature", file_sig_path, base_key + ".sig"),
                ("file_public_key", file_pub_path, base_key + ".pub.pem"),
                ("file_signature_tsq", file_sig_tsq_path, base_key + ".sig.tsq"),
                ("file_signature_tsr", file_sig_tsr_path, base_key + ".sig.tsr"),
            ]

            for label, local_path, key in file_signature_uploads:
                result = upload_with_checksum(
                    s3=s3,
                    bucket=bucket,
                    key=key,
                    path=local_path,
                    metadata={
                        **common_metadata,
                        "artifact-type": label,
                    },
                )

                manifest["s3_objects"][label] = result

            manifest["file_signature"] = {
                "algorithm": "RSA-SHA256",
                "format": "OpenSSL dgst detached signature over raw file bytes",
                "signed_content": "raw file bytes using SHA256 digest",
                "signature_key": base_key + ".sig",
                "public_key": base_key + ".pub.pem",
                "signature_tsq_key": base_key + ".sig.tsq",
                "signature_tsr_key": base_key + ".sig.tsr",
                "signature_tsa_authority": tsa_url,
            }

            manifest["manifest_signature"] = {
                "algorithm": "RSA-SHA256",
                "format": "OpenSSL dgst detached signature",
                "signed_content": "canonical manifest bytes excluding manifest_integrity, manifest_signature, and self-referential signature/manifest S3 objects",
                "signature_key": base_key + ".manifest.sig",
                "public_key": base_key + ".manifest.pub.pem",
                "signature_tsq_key": base_key + ".manifest.sig.tsq",
                "signature_tsr_key": base_key + ".manifest.sig.tsr",
                "signature_tsa_authority": tsa_url,
            }

            attach_manifest_integrity(manifest)

            sign_manifest(
                manifest=manifest,
                canonical_path=manifest_canonical_path,
                signature_path=manifest_sig_path,
                public_key_path=manifest_pub_path,
                signing_key_path=signing_key_path,
                openssl_path=openssl_path,
            )

            create_tsa_files(
                file_path=manifest_sig_path,
                tsq_path=manifest_sig_tsq_path,
                tsr_path=manifest_sig_tsr_path,
                openssl_path=openssl_path,
                tsa_url=tsa_url,
            )

            signing_uploads = [
                ("manifest_signature", manifest_sig_path, base_key + ".manifest.sig"),
                ("manifest_public_key", manifest_pub_path, base_key + ".manifest.pub.pem"),
                ("manifest_signature_tsq", manifest_sig_tsq_path, base_key + ".manifest.sig.tsq"),
                ("manifest_signature_tsr", manifest_sig_tsr_path, base_key + ".manifest.sig.tsr"),
            ]

            for label, local_path, key in signing_uploads:
                result = upload_with_checksum(
                    s3=s3,
                    bucket=bucket,
                    key=key,
                    path=local_path,
                    metadata={
                        **common_metadata,
                        "artifact-type": label,
                    },
                )

                manifest["s3_objects"][label] = result

        attach_manifest_integrity(manifest)
        write_json(manifest_path, manifest)

        manifest_key = base_key + ".manifest.json"

        upload_with_checksum(
            s3=s3,
            bucket=bucket,
            key=manifest_key,
            path=manifest_path,
            metadata={
                **common_metadata,
                "artifact-type": "manifest",
            },
        )

        manifest_records.append(manifest)

        uploaded_new_or_changed += 1

        print(f"Uploaded/verified bundle: s3://{bucket}/{base_key}")
        print(f"SHA-256: {file_sha256}")

    summary_path = witness_dir / "upload_summary.json"
    write_json(summary_path, manifest_records)

    print("\nJob complete.")
    print(f"Scanned files: {scanned_files}")
    print(f"Already verified in S3: {skipped_existing}")
    print(f"Uploaded new/changed bundles: {uploaded_new_or_changed}")
    print(f"Local summary: {summary_path}")

