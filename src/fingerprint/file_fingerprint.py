import hashlib
import math
from pathlib import Path


class FileFingerprint:
    def analyze(self, path: str) -> dict:
        raw = Path(path).read_bytes()
        return {
            "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "entropy": round(self._entropy(raw), 4),
            "magic": self._magic(raw),
            "printable_ratio": round(self._printable(raw), 4),
            "null_ratio": round(raw.count(0) / max(len(raw), 1), 4),
            "line_count": raw.count(b"\n"),
        }

    @staticmethod
    def _entropy(data: bytes) -> float:
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        n = len(data)
        return -sum((c / n) * math.log2(c / n) for c in freq if c)

    @staticmethod
    def _magic(data: bytes) -> str:
        sigs = {
            b"\x1bLua": "lua-bytecode",
            b"PK\x03\x04": "zip",
            b"\x1f\x8b": "gzip",
            b"BZh": "bzip2",
            b"\xfd7zXZ": "xz",
            b"7z\xbc\xaf": "7z",
            b"MZ": "pe-exe",
            b"\x7fELF": "elf",
        }
        for sig, name in sigs.items():
            if data.startswith(sig):
                return name
        return "unknown"

    @staticmethod
    def _printable(data: bytes) -> float:
        if not data:
            return 0.0
        return sum(1 for b in data if 32 <= b < 127) / len(data)
