import yaml
from pathlib import Path


class MoonVeilDetector:
    def __init__(self, config_path="config/version_signatures.yaml",
                 settings_path="config/settings.yaml"):
        self.config_path = Path(config_path)
        self.settings_path = Path(settings_path)
        self.signatures = self._load_yaml(self.config_path)
        self.settings = self._load_yaml(self.settings_path)

    @staticmethod
    def _load_yaml(path):
        if not path.exists():
            return {}
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    def detect(self, source_code: str) -> dict:
        result = {
            "is_moonveil": False,
            "version": None,
            "indicators_found": [],
            "vm_markers_found": [],
            "fallback_used": False,
        }
        versions = self.signatures.get("moonveil", {}).get("versions", {})
        matched_header = False
        for version, sig in versions.items():
            header = sig.get("header", "")
            if header and header in source_code:
                result["is_moonveil"] = True
                result["version"] = version
                matched_header = True
                for ind in sig.get("indicators", []):
                    if ind in source_code:
                        result["indicators_found"].append(ind)
                for mk in sig.get("vm_markers", []):
                    if mk in source_code:
                        result["vm_markers_found"].append(mk)
                break
        if not matched_header:
            det = self.settings.get("detector", {})
            fb_ind = det.get("fallback_indicators", [])
            fb_mk = det.get("fallback_vm_markers", [])
            found_ind = [i for i in fb_ind if i in source_code]
            found_mk = [m for m in fb_mk if m in source_code]
            if found_ind or found_mk:
                result["is_moonveil"] = True
                result["version"] = "unknown"
                result["fallback_used"] = True
                result["indicators_found"] = found_ind
                result["vm_markers_found"] = found_mk
        return result

    def detect_file(self, file_path: str) -> dict:
        with open(file_path, "rb") as f:
            src = f.read().decode("latin-1", errors="replace")
        return self.detect(src)
