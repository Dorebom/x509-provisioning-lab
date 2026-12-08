"""Check source ZIP integrity; --canonical also requires exact serialized bytes."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import posixpath
import re
import sys
import zipfile
from pathlib import Path

# Keep direct-script and package imports working without changing sys.path.
if __package__:
    from .package_source import write_canonical_zip
else:
    from package_source import write_canonical_zip

PREFIX = "x509-provisioning-lab/"
CANONICAL_TOP={'.gitignore','.gitattributes','README.md','README_ja.md','LICENSE','SECURITY.md','CONTRIBUTING.md','GITHUB_SETUP.md','RELEASE_NOTES.md','pyproject.toml','requirements.txt','run_tests.py','run_x509lab.py','run_server.py','run_x509lab_v2.py','run_tests_v2.py'}
CANONICAL_REQUIRED=CANONICAL_TOP | {'artifacts/README.md','.github/workflows/ci.yml','scripts/package_source.py','scripts/verify_archive.py','scripts/run_integration_ci.py','scripts/check_release_matrix.py','src/x509_provisioning_lab/__init__.py','src/x509_provisioning_lab/v2/__init__.py','src/x509_provisioning_lab/fault/__init__.py'}
SECRET_PEM = re.compile(rb"(?m)^-----BEGIN (?:ENCRYPTED |RSA |EC |OPENSSH )?PRIVATE KEY-----\r?$")
CERT_PEM = re.compile(rb"(?m)^-----BEGIN (?:CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST)-----\r?$")
SECRET_SUFFIX = re.compile(r"(?:\.key(?:\.pem|\.der)?|\.p8|\.p12|\.pfx|\.jks|\.env(?:\..*)?)$", re.I)
BANNED = tuple(bytes.fromhex(h) for h in (
    "4543484f4e4554",   # legacy organization marker, coded to avoid reintroducing it in published text
    "53504b4757", "53504b2d4757", "53504b5f4757", "e6a99fe599a8e8aa8de8a8bc",
))


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify(path: Path, *, canonical=False) -> dict:
    # Parse, compare and hash the same immutable snapshot. Reopening the path
    # after validation could report a digest for different bytes.
    raw = path.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        info = archive.infolist()
        names = [x.filename for x in info]
        if len(names) != len(set(names)):
            raise ValueError("DUPLICATE_MEMBER")
        if any(not n.startswith(PREFIX) or n.endswith("/") or "\\" in n or posixpath.normpath(n) != n or ".." in n.split("/") for n in names):
            raise ValueError("UNSAFE_MEMBER_NAME")
        if any((x.external_attr >> 16) & 0o170000 == 0o120000 for x in info):
            raise ValueError("SYMLINK_MEMBER")
        if canonical:
            if names != sorted(names, key=lambda n: n.encode('utf-8')) or archive.comment:
                raise ValueError('NONCANONICAL_ZIP_ORDER_OR_COMMENT')
            if len({n.casefold() for n in names}) != len(names):
                raise ValueError('CASE_COLLISION')
            for x in info:
                if (x.compress_type != zipfile.ZIP_STORED or x.date_time != (2026, 12, 6, 0, 0, 4)
                        or x.create_system != 3 or x.external_attr != (0o100644 << 16)
                        or x.extra or x.comment or x.flag_bits & ~0x800):
                    raise ValueError('NONCANONICAL_ZIP_METADATA')
        bare = {n.removeprefix(PREFIX): archive.read(n) for n in names}
        manifest = bare.pop("MANIFEST.sha256", None)
        if manifest is None:
            raise ValueError("MANIFEST_MISSING")
        rows = [line.split("  ", 1) for line in manifest.decode("utf-8").splitlines()]
        expected = {n: h for h, n in rows}
        if len(rows) != len(expected) or set(expected) != set(bare):
            raise ValueError("MANIFEST_COVERAGE_MISMATCH")
        if canonical:
            canonical_manifest = ''.join(f'{digest(bare[n])}  {n}\n' for n in sorted(bare, key=lambda n: n.encode('utf-8'))).encode('utf-8')
            if manifest != canonical_manifest:
                raise ValueError('NONCANONICAL_MANIFEST')
        for name, body in bare.items():
            if canonical:
                parts=name.split('/')
                if any(not re.fullmatch(r'[A-Za-z0-9_.-]+', part) or part in ('.','..') or part.endswith('.') for part in parts):
                    raise ValueError('NONPORTABLE_SOURCE_NAME:'+name)
                allowed=(name=='artifacts/README.md' or (len(parts)==1 and name in CANONICAL_TOP) or (parts[0] in {'src','tests','scripts','docs','.github'} and Path(name).suffix.lower() in {'.py','.md','.toml','.txt','.ps1','.yml','.yaml','.json'}))
                if not allowed or any(part in {'.git','__pycache__','.venv','dist','build','.pytest_cache','.mypy_cache','.ruff_cache'} for part in parts):
                    raise ValueError('UNEXPECTED_SOURCE_MEMBER:'+name)
            if digest(body) != expected[name]:
                raise ValueError(f"MANIFEST_HASH_MISMATCH:{name}")
            if name.startswith("artifacts/") and name != "artifacts/README.md":
                raise ValueError("RUNTIME_ARTIFACT_IN_ARCHIVE")
            if SECRET_SUFFIX.search(name) or SECRET_PEM.search(body) or CERT_PEM.search(body) or any(t in body for t in BANNED):
                raise ValueError(f"PRIVATE_MATERIAL_OR_TOKEN:{name}")
        if canonical and not CANONICAL_REQUIRED <= set(bare):
            raise ValueError("REQUIRED_SOURCE_MISSING:"+str(sorted(CANONICAL_REQUIRED-set(bare))))
        if canonical:
            # zipfile accepts self-extracting prefixes, trailing bytes and
            # gaps, and does not expose every local-header field. The member
            # checks above are necessary but cannot cover those bytes.
            rebuilt = io.BytesIO()
            write_canonical_zip(rebuilt, [*bare.items(), ("MANIFEST.sha256", manifest)])
            if rebuilt.getvalue() != raw:
                raise ValueError("NONCANONICAL_ZIP_BYTES")
        return {"schema": "x509lab.archive-validation/v1", "status": "PASS",
                "zip_sha256": digest(raw), "member_count": len(names),
                "manifest_entries": len(rows), "runtime_artifacts_included": False}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--canonical", action="store_true")
    args = cli.parse_args()
    try:
        print(json.dumps(verify(args.archive, canonical=args.canonical), indent=2))
        sys.exit(0)
    except (OSError, ValueError, zipfile.BadZipFile, UnicodeError) as exc:
        print(json.dumps({"status": "FAIL", "reason": str(exc)}))
        sys.exit(2)
