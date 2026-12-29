"""Bodhi Seal Engine v2.0 — Real Cryptographic Binary Merkle Tree (SHA-256) & SLSA Provenance v1."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

OWNER = os.environ.get("REPO_OWNER", "100048777766367")
TARGET_REPO = os.environ.get("TARGET_REPO", "retina").strip() or "retina"
LOCAL_TARGET_DIR = os.environ.get("LOCAL_TARGET_DIR", "").strip()
WORK_DIR = Path(os.environ.get("BODHI_WORK_DIR", "/tmp/bodhi_seal"))
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules"}


def acquire_target(target_repo: str) -> tuple[Path, str]:
    if LOCAL_TARGET_DIR and Path(LOCAL_TARGET_DIR).is_dir():
        return Path(LOCAL_TARGET_DIR), "local_dir"
    WORK_DIR.mkdir(parents=True, exist_ok=True)
    dest = WORK_DIR / target_repo
    if not dest.exists():
        url = f"https://github.com/{OWNER}/{target_repo}.git"
        res = subprocess.run(["git", "clone", "--depth", "1", url, str(dest)], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Unable to clone {url}: {res.stderr.strip()}")
    commit_res = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True)
    return dest, (commit_res.stdout.strip() if commit_res.returncode == 0 else "unknown")


def compute_merkle_tree(scan_root: Path) -> tuple[str, list[dict[str, Any]]]:
    """Computes deterministic binary SHA-256 Merkle root over all tracked files."""
    leaves_meta: list[dict[str, Any]] = []
    leaf_hashes: list[bytes] = []

    rel_paths: list[str] = []
    for root, dirnames, filenames in os.walk(scan_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            if fn.endswith((".pyc", ".pyo")):
                continue
            fp = Path(root) / fn
            rel_paths.append(os.path.relpath(fp, scan_root).replace("\\", "/"))

    for rel in sorted(rel_paths):
        raw = (scan_root / rel).read_bytes()
        file_sha = hashlib.sha256(raw).hexdigest()
        leaf_digest = hashlib.sha256(rel.encode("utf-8") + b"\x00" + raw).digest()
        leaf_hashes.append(leaf_digest)
        leaves_meta.append({"path": rel, "sha256": file_sha, "bytes": len(raw)})

    if not leaf_hashes:
        return hashlib.sha256(b"EMPTY_TREE").hexdigest(), []

    level = leaf_hashes
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(hashlib.sha256(left + right).digest())
        level = next_level

    return level[0].hex(), leaves_meta


def main() -> dict[str, Any]:
    scan_root, commit_sha = acquire_target(TARGET_REPO)
    merkle_root, leaves = compute_merkle_tree(scan_root)

    Path("synapses").mkdir(parents=True, exist_ok=True)
    state_file = Path("synapses/state.json")
    prev_epoch = 0
    if state_file.is_file():
        try:
            prev_epoch = int(json.loads(state_file.read_text(encoding="utf-8")).get("generation_epoch", 0))
        except Exception:
            pass
    epoch = prev_epoch + 1
    ts = int(time.time())
    utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cid = hashlib.shake_256(f"seal_v2_{epoch}_{TARGET_REPO}_{commit_sha}_{merkle_root}".encode("utf-8")).hexdigest(64)

    provenance = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [
            {
                "name": f"https://github.com/{OWNER}/{TARGET_REPO}",
                "digest": {
                    "gitCommit": commit_sha,
                    "merkleRootSha256": merkle_root,
                },
            }
        ],
        "predicate": {
            "buildDefinition": {
                "buildType": "https://bodhi.network/factory/seal/v2",
                "externalParameters": {"target_repo": TARGET_REPO, "owner": OWNER},
            },
            "runDetails": {
                "builder": {"id": f"https://github.com/{OWNER}/seal"},
                "metadata": {"epoch": epoch, "finishedOn": utc_str, "quantumCid": cid},
                "fileCount": len(leaves),
                "totalBytes": sum(x["bytes"] for x in leaves),
            },
        },
        "files_manifest": leaves[:200],
    }

    Path("synapses/slsa_provenance.json").write_text(json.dumps(provenance, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    state_file.write_text(
        json.dumps({"generation_epoch": epoch, "last_timestamp": ts, "updated_utc": utc_str, "target_repo": TARGET_REPO, "commit_sha": commit_sha, "merkle_root_sha256": merkle_root, "file_count": len(leaves), "quantum_cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    Path("synapse_forward.json").write_text(
        json.dumps({"contract": "bodhi.seal.v2", "identity": f"{OWNER}/seal", "epoch": epoch, "timestamp": ts, "target_repo": TARGET_REPO, "merkle_root_sha256": merkle_root, "file_count": len(leaves), "cid": cid}, indent=4, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    readme = f"""# 🔏 BODHI SEAL v2.0 — TRẠM NIÊM PHONG MERKLE ROOT & CHỨNG CHỈ SLSA v1

> **Hợp đồng:** `bodhi.seal.v2` | **Kỷ nguyên:** `#{epoch}` | **Cập nhật:** `{utc_str}`
> **Đối tượng niêm phong:** [`{OWNER}/{TARGET_REPO}`](https://github.com/{OWNER}/{TARGET_REPO}) (`@{commit_sha[:12]}`)

| Thuộc Tính Niêm Phong | Giá Trị Mật Mã Thực |
| :--- | :--- |
| **SHA-256 Binary Merkle Root** | `{merkle_root}` |
| **Tổng tệp đã băm lá cây** | `{len(leaves)}` tệp (`{sum(x['bytes'] for x in leaves):,}` bytes) |
| **Chuẩn Provenance** | `https://slsa.dev/provenance/v1` ([`synapses/slsa_provenance.json`](synapses/slsa_provenance.json)) |
| **Chứng chỉ CID** | `{cid[:24]}...` |
"""
    Path("README.md").write_text(readme, encoding="utf-8", newline="\n")
    print(f"🔏 [SEAL v2.0] Sealed {TARGET_REPO}@{commit_sha[:10]} ({len(leaves)} files) -> Merkle Root: {merkle_root[:24]}...")
    return provenance


if __name__ == "__main__":
    main()
