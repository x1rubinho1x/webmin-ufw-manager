"""Build the Webmin installer from the repository, including Unix file modes."""

import gzip
import io
import os
from pathlib import Path
import re
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "ufw-manager"
MODULE_FILES = (
    "README.md", "module.info", "defaultacl", "acl_security.pl", "index.cgi",
    "change.cgi", "ufw-manager-lib.pl", "ufw-ui.pl", "manager.py", "messages.py",
    "rule_view.py", "columns.js", "columns.css", "selection.js", "lang/en",
)


def build():
    info = dict(line.split("=", 1) for line in
                (MODULE / "module.info").read_text(encoding="utf-8").splitlines() if line)
    version = info["version"]
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", version):
        raise ValueError(f"Invalid module version: {version!r}")

    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    output = dist / f"ufw-manager-{version}.wbm.gz"
    sources = {name: MODULE / name for name in MODULE_FILES}
    sources["LICENSE"] = ROOT / "LICENSE"
    with tempfile.NamedTemporaryFile(dir=dist, delete=False) as tmp:
        temporary = Path(tmp.name)
    try:
        with temporary.open("wb") as dest, gzip.GzipFile(
            fileobj=dest, mode="wb", filename="", mtime=0
        ) as compressed, tarfile.open(
            fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT
        ) as archive:
            for name in ("ufw-manager", "ufw-manager/lang"):
                directory = tarfile.TarInfo(name)
                directory.type = tarfile.DIRTYPE
                directory.mode = 0o755
                archive.addfile(directory)
            for name, path in sorted(sources.items()):
                data = path.read_bytes()
                item = tarfile.TarInfo(f"ufw-manager/{name}")
                item.mode = 0o755 if name.endswith(".cgi") else 0o644
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
        os.replace(temporary, output)
    finally:
        temporary.unlink(missing_ok=True)
    return output


if __name__ == "__main__":
    print(build())
