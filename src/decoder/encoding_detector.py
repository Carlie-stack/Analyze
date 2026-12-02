import re
import string


class EncodingDetector:
    BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
    BASE85_CHARS = set(string.ascii_letters + string.digits +
                       "!#$%&()*+-;<=>?@^_`{|}~")
    HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

    def detect(self, data: bytes) -> dict:
        if not data:
            return {"encoding": "empty", "confidence": 0.0}
        text = data.decode("latin-1", errors="replace")
        scores = {
            "base64": self._score_base64(text),
            "base85": self._score_base85(text),
            "hex": self._score_hex(text),
            "raw": 0.0,
        }
        best = max(scores.items(), key=lambda x: x[1])
        return {
            "encoding": best[0],
            "confidence": round(best[1], 3),
            "all_scores": {k: round(v, 3) for k, v in scores.items()},
            "length": len(data),
            "printable_ratio": round(
                sum(1 for b in data if 32 <= b < 127) / len(data), 3
            ),
        }

    def _score_base64(self, text):
        stripped = text.strip()
        if not self.BASE64_RE.match(stripped):
            return 0.0
        return min(1.0, len(stripped) / 100)

    def _score_base85(self, text):
        total = len(text)
        if total == 0:
            return 0.0
        hits = sum(1 for c in text if c in self.BASE85_CHARS)
        ratio = hits / total
        return ratio if ratio > 0.85 else 0.0

    def _score_hex(self, text):
        stripped = text.strip()
        if len(stripped) < 4 or len(stripped) % 2 != 0:
            return 0.0
        if not self.HEX_RE.match(stripped):
            return 0.0
        return 0.9
