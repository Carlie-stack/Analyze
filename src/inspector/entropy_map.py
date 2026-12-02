
import math
from collections import Counter


class EntropyMap:
    def __init__(self, window_size=1024):
        self.window_size = window_size

    def analyze(self, data: bytes) -> dict:
        if not data:
            return {"error": "empty data"}

        windows = []
        total_windows = 0

        for i in range(0, len(data), self.window_size):
            chunk = data[i:i + self.window_size]
            ent = self._calc_entropy(chunk)
            windows.append({
                "offset": i,
                "length": len(chunk),
                "entropy": round(ent, 3)
            })
            total_windows += 1

        avg_entropy = sum(w["entropy"] for w in windows) / total_windows
        high_entropy_regions = [w for w in windows if w["entropy"] > 7.0]

        return {
            "average_entropy": round(avg_entropy, 3),
            "windows_analyzed": total_windows,
            "high_entropy_blocks": high_entropy_regions[:20]
        }

    @staticmethod
    def _calc_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        counter = Counter(data)
        length = len(data)
        entropy = 0.0
        for count in counter.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy
