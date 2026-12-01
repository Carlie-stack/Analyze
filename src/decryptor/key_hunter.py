import re


class KeyHunter:
    def __init__(self):
        self.patterns = [
            re.compile(r"bit32\.bxor\s*\(\s*([^,]+),\s*([^)]+)\)"),
            re.compile(r"\bbxor\s*\(\s*([^,]+),\s*([^)]+)\)"),
            re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*~\s*([A-Za-z0-9_]+)"),
        ]

    def find_candidates(self, source_code: str) -> list:
        candidates = []
        seen = set()
        for pat in self.patterns:
            for m in pat.finditer(source_code):
                left = m.group(1).strip()
                right = m.group(2).strip()
                key = (left, right)
                if key in seen:
                    continue
                seen.add(key)
                candidates.append({
                    "start": m.start(),
                    "left": left,
                    "right": right,
                })
        return candidates
