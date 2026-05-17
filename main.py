import argparse
import sys
from pathlib import Path

from s3_upload import process_folder
from tsa import DIGICERT_TSA_URL
from verify import verify_s3_bundle


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="witness-capture",
        description="SHA256 + TSA + S3 witness evidence uploader/verifier",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    upload = sub.add_parser("upload", help="Upload a folder as witness evidence")
    upload.add_argument("folder")
    upload.add_argument("--bucket", required=True)
    upload.add_argument("--prefix", default="witness-capture")
    upload.add_argument("--profile", default=None)
    upload.add_argument("--region", default="ap-southeast-2")
    upload.add_argument("--openssl", default="C:\\OpenSSL-Win64\\bin\\openssl.exe")
    upload.add_argument("--tsa-url", default=DIGICERT_TSA_URL)
    upload.add_argument("--verify-download", action="store_true")
    upload.add_argument("--signing-key", default=None)

    verify = sub.add_parser("verify", help="Verify an existing S3 evidence bundle")
    verify.add_argument("--bucket", required=True)
    verify.add_argument("--key", required=True)
    verify.add_argument("--profile", default=None)
    verify.add_argument("--region", default="ap-southeast-2")

    args = parser.parse_args()

    if args.command == "upload":
        process_folder(
            folder=Path(args.folder),
            bucket=args.bucket,
            prefix=args.prefix,
            profile=args.profile,
            region=args.region,
            openssl_path=args.openssl,
            tsa_url=args.tsa_url,
            verify_download=args.verify_download,
            signing_key=args.signing_key,
        )

    elif args.command == "verify":
        verify_s3_bundle(
            bucket=args.bucket,
            key=args.key,
            profile=args.profile,
            region=args.region,
        )


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"\nERROR: {e}", file=sys.stderr)
        sys.exit(1)
