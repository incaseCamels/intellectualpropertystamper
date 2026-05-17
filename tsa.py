import subprocess
import urllib.request
from pathlib import Path


DIGICERT_TSA_URL = "http://timestamp.digicert.com"


def run_command(cmd: list[str]) -> None:
    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        raise RuntimeError(
            f"Command failed:\n{' '.join(cmd)}\n\nSTDOUT:\n{result.stdout}\n\nSTDERR:\n{result.stderr}"
        )


def create_tsa_files(
    file_path: Path,
    tsq_path: Path,
    tsr_path: Path,
    openssl_path: str,
    tsa_url: str = DIGICERT_TSA_URL,
) -> None:
    run_command([
        openssl_path,
        "ts",
        "-query",
        "-data", str(file_path),
        "-sha256",
        "-cert",
        "-out", str(tsq_path),
    ])

    req = urllib.request.Request(
        tsa_url,
        data=tsq_path.read_bytes(),
        headers={"Content-Type": "application/timestamp-query"},
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=60) as response:
        tsr_path.write_bytes(response.read())

    if not tsr_path.exists() or tsr_path.stat().st_size == 0:
        raise RuntimeError("TSA receipt was not created or is empty")