"""Build the Lambda package deterministically.

Same source tree -> byte-identical zip (sorted entries, fixed timestamps and
permissions), so the digest in the provenance attestation can be reproduced.

  python tools/package.py dist/ceg-lambda.zip
"""

from __future__ import annotations

import hashlib
import sys
import zipfile
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
FIXED_TIME = (2020, 1, 1, 0, 0, 0)


def build(out: Path) -> str:
    files = sorted(
        p for p in SRC.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.suffix == ".py"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    # ZIP_STORED: deflate output depends on the zlib build, which broke byte-identity
    # between a laptop and the GitHub runner. Stored entries are identical everywhere.
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_STORED) as zf:
        for path in files:
            info = zipfile.ZipInfo(path.relative_to(SRC).as_posix(), date_time=FIXED_TIME)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED
            zf.writestr(info, path.read_bytes())
    return hashlib.sha256(out.read_bytes()).hexdigest()


if __name__ == "__main__":
    print(build(Path(sys.argv[1])))
