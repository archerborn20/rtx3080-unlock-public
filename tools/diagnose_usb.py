"""Offline USB/report audit. Never executes EFI, touches GPU registers or writes to USB."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import stat
import sys

MAX_REPORT = 1024 * 1024
MAX_EFI = 8 * 1024 * 1024
FINAL = re.compile(
    r"^FINAL status=(0x[0-9a-fA-F]+|0) stage=([\w-]+) "
    r"attempted=([01]) driver_release=([01]) clean=([01])(?: .*)?$",
    re.MULTILINE,
)
SS0 = re.compile(r"^cold state: .*?\bSS0=(0x[0-9a-fA-F]+)\b", re.MULTILINE)


def checked_file(root, relative, max_bytes, expected_bytes=None):
    """Open only regular files under the selected root, with a bounded read."""
    path = root / relative
    resolved = path.resolve(strict=True)
    if root not in resolved.parents or path.is_symlink():
        raise ValueError("path escapes selected root or is a link")
    size = resolved.stat()
    if not stat.S_ISREG(size.st_mode):
        raise ValueError("not a regular file")
    if size.st_size > max_bytes:
        raise ValueError("file exceeds size bound")
    if expected_bytes is not None and size.st_size != expected_bytes:
        raise ValueError("incorrect file size")
    with resolved.open("rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) != size.st_size or len(data) > max_bytes:
        raise ValueError("file changed or could not be read completely")
    return data


def parse_report(data):
    if not data or any(byte < 32 and byte not in (9, 10, 13) for byte in data):
        raise ValueError("empty or contains non-text control bytes")
    text = data.decode("utf-8-sig", errors="strict").replace("\r\n", "\n")
    version = text.splitlines()[0]
    if not version.startswith("RTX3080 "):
        raise ValueError("unrecognized report header")
    matches = list(FINAL.finditer(text))
    ss0 = sorted(set(SS0.findall(text)))
    if not matches:
        if re.search(r"^DIAGNOSTIC FINAL status=0\b.*attempted=0", text, re.MULTILINE):
            return dict(version=version, result="diagnostic_only", ss0_observed=ss0)
        if "GPU writes=none; GPU resets=none; boot-variable changes=none" in text:
            return dict(version=version, result="diagnostic_only", ss0_observed=ss0)
        raise ValueError("missing complete FINAL record")
    if len(matches) != 1:
        raise ValueError("ambiguous multiple FINAL records")
    status, stage, attempted, released, clean = matches[0].groups()
    result = "other_failure"
    if int(status, 0) == 0 and stage == "transaction" and (attempted, released, clean) == ("1", "1", "1"):
        result = "transaction_reported_clean"
    elif int(status, 0) != 0 and stage in ("cold-state", "armed-cold-state") and (attempted, released, clean) == ("0", "0", "1"):
        result = "cold_state_refused"
    elif int(status, 0) != 0 and (attempted, released, clean) == ("0", "0", "1"):
        result = "preflight_refused"
    elif int(status, 0) != 0 and (attempted == "1" or released == "1" or clean == "0"):
        result = "transaction_or_cleanup_failure"
    refusal = next((line.split(":", 1)[1].strip() for line in text.splitlines()
                    if line.startswith("cold-state refusal:")), None)
    return dict(version=version, result=result, status=status, stage=stage,
                attempted=int(attempted), driver_release=int(released), clean=int(clean),
                ss0_observed=ss0, refusal=refusal)


def audit(usb_root, manifest):
    root = Path(usb_root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("USB root must be a directory")
    entries = json.loads(Path(manifest).read_text(encoding="utf-8-sig"))
    names = [entry["Name"] for entry in entries]
    if (len(names) != 5 or len(set(names)) != 5 or
            any(not re.fullmatch(r"[a-z0-9_.-]+\.bin", name) for name in names)):
        raise ValueError("invalid asset manifest")
    assets = []
    for entry in entries:
        name = entry["Name"]
        try:
            data = checked_file(root, Path("RTX3080-UNLOCK/ASSETS") / name,
                                entry["Bytes"], entry["Bytes"])
            ok = hashlib.sha256(data).hexdigest() == entry["Sha256"].lower()
            assets.append(dict(name=name, ok=ok, error=None if ok else "SHA256 mismatch"))
        except (OSError, ValueError) as exc:
            assets.append(dict(name=name, ok=False, error=type(exc).__name__))
    try:
        data = checked_file(root, Path("EFI/BOOT/BOOTX64.EFI"), MAX_EFI)
        efi = dict(readable=True, sha256=hashlib.sha256(data).hexdigest(),
                   authenticity_verified=False)
    except (OSError, ValueError):
        efi = dict(readable=False, sha256=None, authenticity_verified=False)
    reports = []
    payload = (root / "RTX3080-UNLOCK").resolve(strict=True)
    if root not in payload.parents or not payload.is_dir():
        raise ValueError("invalid payload directory")
    for directory in sorted(payload.iterdir(), key=lambda p: p.name):
        if not re.fullmatch(r"RUN\d+", directory.name):
            continue
        try:
            data = checked_file(root, directory.relative_to(root) / "REPORT.TXT", MAX_REPORT)
            report = parse_report(data)
        except (OSError, ValueError) as exc:
            report = dict(result="missing_or_corrupt_report", error=type(exc).__name__)
        reports.append(dict(run=directory.name, **report))
    reports.sort(key=lambda row: int(row["run"][3:]))
    source_archive = (payload / "SOURCE.zip").is_file()
    integrity_issues = (not efi["readable"] or any(not asset["ok"] for asset in assets)
                        or any(row["result"] == "missing_or_corrupt_report" for row in reports))
    latest = reports[-1] if reports else None
    # A clean log does not establish GPU safety, firmware authenticity or Windows performance.
    code = 2 if integrity_issues else 1 if not latest or latest["result"] != "transaction_reported_clean" else 0
    return dict(assets=assets, efi=efi, source_archive_present=source_archive,
                reports=reports, latest=latest, integrity_issues=integrity_issues,
                hardware_validated=False, exit_code=code)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("usb_root", type=Path, help="USB root or read-only backup root")
    args = parser.parse_args(argv)
    try:
        result = audit(args.usb_root, Path(__file__).resolve().parents[1] / "unlock/assets.json")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps(dict(error=type(exc).__name__, hardware_validated=False)))
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
