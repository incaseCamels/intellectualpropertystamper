from pathlib import Path
import subprocess
import sys

OPENSSL = r"C:\OpenSSL-Win64\bin\openssl.exe"

KEYS_DIR = Path("keys")
PRIVATE_KEY = KEYS_DIR / "manifest_signing_key.pem"
PUBLIC_KEY = KEYS_DIR / "manifest_signing_pub.pem"


def run(cmd: list[str]) -> None:
    print(f"\nRunning: {' '.join(cmd)}")

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
    )

    if result.stdout:
        print(result.stdout)

    if result.returncode != 0:
        print(result.stderr, file=sys.stderr)
        raise RuntimeError(f"Command failed with exit code {result.returncode}")


def main() -> None:
    KEYS_DIR.mkdir(exist_ok=True)

    if PRIVATE_KEY.exists():
        raise RuntimeError(
            f"Refusing to overwrite existing private key: {PRIVATE_KEY}"
        )

    print("Generating RSA-3072 private key...")

    run([
        OPENSSL,
        "genpkey",
        "-algorithm", "RSA",
        "-pkeyopt", "rsa_keygen_bits:3072",
        "-out", str(PRIVATE_KEY),
    ])

    print("Generating public key...")

    run([
        OPENSSL,
        "pkey",
        "-in", str(PRIVATE_KEY),
        "-pubout",
        "-out", str(PUBLIC_KEY),
    ])

    print("\nKey generation complete.")
    print(f"Private key: {PRIVATE_KEY.resolve()}")
    print(f"Public key : {PUBLIC_KEY.resolve()}")


if __name__ == "__main__":
    main()
