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
            "variant": None,
            "indicators_found": [],
            "vm_markers_found": [],
            "fallback_used": False,
        }

        versions = self.signatures.get("moonveil", {}).get("versions", {})
        matched_version = None

        for version, sig in versions.items():
            header = sig.get("header", "")
            if header and header in source_code:
                matched_version = version
                result["indicators_found"] = [
                    ind for ind in sig.get("indicators", []) if ind in source_code
                ]
                result["vm_markers_found"] = [
                    mk for mk in sig.get("vm_markers", []) if mk in source_code
                ]
                break

        if not matched_version:
            det = self.settings.get("detector", {})
            fb_ind = det.get("fallback_indicators", [])
            fb_mk = det.get("fallback_vm_markers", [])

            found_ind = [i for i in fb_ind if i in source_code]
            found_mk = [m for m in fb_mk if m in source_code]

            if len(found_ind) >= 2 or len(found_mk) >= 1:
                result["fallback_used"] = True
                result["indicators_found"] = found_ind
                result["vm_markers_found"] = found_mk
                matched_version = "unknown-no-header"

        if not matched_version:
            return result

        result["is_moonveil"] = True
        result["version"] = matched_version

        if "function(g)return function(f,a,e,h,c,d)" in source_code:
            result["variant"] = "fox"
        elif "function(c)return function(...)" in source_code and "a.L[e]=a.d" in source_code:
            result["variant"] = "skid"
        elif "q=function(g,c,h,...)" in source_code and "g.L[-0x" in source_code:
            result["variant"] = "unknown-q-decoder"
        else:
            result["variant"] = "unknown"

        return result

    def detect_file(self, file_path: str) -> dict:
        with open(file_path, "rb") as f:
            src = f.read().decode("latin-1", errors="replace")
        return self.detect(src)
