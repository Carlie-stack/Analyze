import re


class RegionMapper:
    PATTERNS = [
        ("string_literal", r'"(?:[^"\\]|\\.)*"'),
        ("long_string", r"\[\[.*?\]\]"),
        ("vm_dispatch", r"g\.L\[[^\]]+\]"),
        ("vm_call", r"g:[A-Za-z]\("),
        ("loop", r"while\s+true\s+do"),
        ("function", r"function\s*[A-Za-z_(]"),
        ("xor_op", r"(?:bit32\.)?bxor\s*\(|[A-Za-z0-9_]\s*~\s*[A-Za-z0-9_]"),
    ]

    def map(self, source: str) -> dict:
        regions = []
        for name, pat in self.PATTERNS:
            for m in re.finditer(pat, source):
                regions.append({
                    "type": name,
                    "start": m.start(),
                    "end": m.end(),
                    "length": m.end() - m.start(),
                })
        regions.sort(key=lambda r: r["start"])
        return {
            "regions": regions,
            "summary": self._summary(regions),
            "priority_targets": self._priority(source, regions),
        }

    @staticmethod
    def _summary(regions):
        out = {}
        for r in regions:
            out.setdefault(r["type"], {"count": 0, "total_bytes": 0})
            out[r["type"]]["count"] += 1
            out[r["type"]]["total_bytes"] += r["length"]
        return out

    @staticmethod
    def _priority(source, regions):
        targets = []
        for r in regions:
            if r["type"] in ("long_string", "string_literal") and r["length"] > 200:
                targets.append({
                    "start": r["start"],
                    "end": r["end"],
                    "length": r["length"],
                    "reason": "large blob candidate payload",
                })
        return sorted(targets, key=lambda t: -t["length"])[:10]
