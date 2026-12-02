import json
from pathlib import Path
from datetime import datetime

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


class KnowledgeBase:
    def __init__(self, path=None):
        if path is None:
            path = REPO_ROOT / "output" / "knowledge.json"
        self.path = Path(path)
        self.data = self._load()

    def _load(self):
        if self.path.exists():
            return json.loads(self.path.read_text(encoding="utf-8"))
        return {
            "samples": [],
            "opcode_guesses": {},
            "key_hits": [],
            "vm_analyses": []
        }

    def add_sample(self, fingerprint: dict, detection: dict,
                   regions: dict, notes: str = "", 
                   entropy_info: dict = None, string_info: dict = None):
        sample_data = {
            "ts": datetime.now().isoformat(),
            "sha256": fingerprint.get("sha256"),
            "size": fingerprint.get("size"),
            "entropy": fingerprint.get("entropy"),
            "magic": fingerprint.get("magic"),
            "detection": detection,
            "region_summary": regions.get("summary", {}),
            "notes": notes,
        }
        
        if entropy_info:
            sample_data["entropy_map"] = {
                "average": entropy_info.get("average_entropy"),
                "high_blocks_count": len(entropy_info.get("high_entropy_blocks", []))
            }
        
        if string_info:
            sample_data["string_index"] = {
                "ascii_count": string_info.get("total_ascii_strings"),
                "base85_candidates": string_info.get("total_base85_candidates")
            }
            
        self.data["samples"].append(sample_data)
        self._save()

    def record_opcode(self, op_id: str, guess: str):
        self.data["opcode_guesses"][op_id] = guess
        self._save()

    def record_key(self, blob_sha: str, key_hex: str, verified: bool):
        self.data["key_hits"].append({
            "blob": blob_sha,
            "key": key_hex,
            "verified": verified,
        })
        self._save()

    def record_vm(self, sha256: str, vm_summary: dict):
        self.data.setdefault("vm_analyses", []).append({
            "sha256": sha256,
            "ts": datetime.now().isoformat(),
            "summary": vm_summary,
        })
        self._save()

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.data, indent=2),
                             encoding="utf-8")

    def suggest_for_opcode(self, op_id: str):
        return self.data["opcode_guesses"].get(op_id)
