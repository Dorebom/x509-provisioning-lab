"""Build side-specific ZIPs from checked Run bytes, never arbitrary paths."""
import io
import zipfile
from cryptography.hazmat.primitives import serialization as ser
from cryptography.exceptions import UnsupportedAlgorithm
from ..v2 import pki
from ..v2.errors import LabError, require
from ..v2.store import canonical, digest
from .models import json_data
from .store import PUBLIC_FILES
from .generator import CORRUPT_KEY, encoding


def build_bundle(manifest, files, request, key_bytes, secrets):
    side=request.side
    prefix=side+'.'
    out={n.removeprefix(prefix):b for n,b in files.items() if n in PUBLIC_FILES and n.startswith(prefix)}
    kind=manifest.key_plan[side].kind
    key_integrity=None
    if request.include_private_key:
        require(type(key_bytes) is bytes,'KEY_NOT_AVAILABLE','Leaf key unavailable',409)
        if kind=='corrupt':
            require(key_bytes==CORRUPT_KEY,'FAULT_INSPECTION_FAILED','Unexpected corrupt key marker',409)
            key_integrity='INTENTIONALLY_CORRUPT'
        else:
            # The service has already verified correspondence to the pinned
            # source / intentional mismatch. Never substitute a normal key.
            try:
                loader=ser.load_pem_private_key if manifest.artifact_format=='pem' else ser.load_der_private_key
                key=loader(key_bytes,pki.secret(secrets.leaf,'leaf'))
                pki.p256(key.public_key())
                if request.key_encryption=='unencrypted':
                    key_bytes=key.private_bytes(encoding(manifest.artifact_format),ser.PrivateFormat.PKCS8,ser.NoEncryption())
            except (ValueError,TypeError,UnsupportedAlgorithm) as exc:
                raise LabError('KEY_NOT_AVAILABLE','Leaf key cannot be exported',409) from exc
            key_integrity='INTENTIONALLY_MISMATCHED' if kind in ('fault','replacement') else 'MATCHED_SOURCE'
        out['leaf.key.'+manifest.artifact_format]=key_bytes
    else:
        require(key_bytes is None,'INTERNAL_ERROR','Unexpected private material',500)
    m=json_data(manifest)
    # The ZIP inventory describes actual, unprefixed member names. Keep the
    # source bindings and expected outcome, but do not advertise other-side
    # files as being present in this archive.
    m.update(side=side,contains_private_key=request.include_private_key,
             export_format=manifest.artifact_format,
             key_encryption=(request.key_encryption if request.include_private_key and kind!='corrupt' else None),
             key_integrity=key_integrity,
             export_at=pki.iso(pki.now()),
             presented_chain={side:[n.removeprefix(prefix) for n in manifest.presented_chain[side]]},
             expected_absent=[n.removeprefix(prefix) for n in manifest.expected_absent if n.startswith(prefix)],
             expected_malformed=[n.removeprefix(prefix) for n in manifest.expected_malformed if n.startswith(prefix)]+(['leaf.key.'+manifest.artifact_format] if request.include_private_key and kind=='corrupt' else []),
             artifact_sha256={n:digest(b) for n,b in out.items()})
    out['manifest.json']=canonical(m)+b'\n'
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
        for name,data in sorted(out.items()):
            zi=zipfile.ZipInfo(name);zi.create_system=3;zi.external_attr=0o100600<<16;zi.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(zi,data)
    return buf.getvalue()
