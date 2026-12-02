import subprocess
import tempfile
import os
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


class LuauHarness:
    def __init__(self):
        cfg_path = REPO_ROOT / "config" / "settings.yaml"
        cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
        sb = cfg.get("sandbox", {})

        if not sb.get("enabled", False):
            raise RuntimeError("Sandbox disabled in settings.yaml — static mode only")
        if not sb.get("allow_execution", False):
            raise RuntimeError("Execution disabled in settings.yaml")

        self.luau_binary = sb.get("luau_binary", "luau")
        self.timeout = sb.get("timeout_seconds", 10)
        self.inject_hook = sb.get("inject_hook", False)
        self.synthetic_only = sb.get("synthetic_fixtures_only", True)
        self.hook_path = Path(__file__).parent / "hook_injector.lua"

    def _combine(self, script_path: str) -> str:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".lua", delete=False, encoding="utf-8"
        ) as f:
            if self.inject_hook and self.hook_path.exists():
                f.write(self.hook_path.read_text(encoding="utf-8"))
                f.write("\n-- ==== target ====\n")
            target = Path(script_path)
            f.write(target.read_text(encoding="latin-1", errors="replace"))
            return f.name

    def run_file(self, script_path: str, hook_path: str = None) -> dict:
        result = {
            "success": False,
            "stdout": "",
            "stderr": "",
            "returncode": None,
            "combined_path": None,
        }
        combined = None
        try:
            combined = self._combine(script_path)
            result["combined_path"] = combined
            proc = subprocess.run(
                [self.luau_binary, combined],
                capture_output=True, timeout=self.timeout, text=True,
            )
            result["stdout"] = proc.stdout
            result["stderr"] = proc.stderr
            result["returncode"] = proc.returncode
            result["success"] = proc.returncode == 0
        except FileNotFoundError:
            result["stderr"] = f"Luau binary not found: {self.luau_binary}"
        except subprocess.TimeoutExpired:
            result["stderr"] = "Execution timed out"
        finally:
            if combined:
                try:
                    os.unlink(combined)
                except OSError:
                    pass
        return result

    def run_source(self, source_code: str) -> dict:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".lua", delete=False, encoding="utf-8"
        ) as f:
            f.write(source_code)
            tmp = f.name
        try:
            return self.run_file(tmp)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
