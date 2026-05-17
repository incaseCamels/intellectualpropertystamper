import base64
import hashlib
from pathlib import Path

from botocore.exceptions import ClientError


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()

    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)

    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_hex_to_base64(hex_hash: str) -> str:
    return base64.b64encode(bytes.fromhex(hex_hash)).decode("ascii")


def s3_object_matches_hash(s3, bucket: str, key: str, local_sha256_hex: str) -> bool:
    expected_b64 = sha256_hex_to_base64(local_sha256_hex)

    try:
        head = s3.head_object(
            Bucket=bucket,
            Key=key,
            ChecksumMode="ENABLED",
        )
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code in ("404", "NoSuchKey", "NotFound"):
            return False
        raise

    s3_checksum = head.get("ChecksumSHA256")
    metadata_hash = head.get("Metadata", {}).get("original-sha256")

    if s3_checksum == expected_b64:
        return True

    if metadata_hash and metadata_hash.lower() == local_sha256_hex.lower():
        print(f"WARNING: metadata hash matches but native S3 checksum missing/mismatch for {key}")
        return True

    return False