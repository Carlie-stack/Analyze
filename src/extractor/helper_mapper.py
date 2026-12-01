import re


class HelperMapper:
    def __init__(self):
        self.patterns = [
            re.compile(r"local\s+function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)"),
            re.compile(r"function\s+([A-Za-z_][A-Za-z0-9_.]*)\s*\(([^)]*)\)"),
            re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*function\s*\(([^)]*)\)"),
        ]

    def map_helpers(self, source_code: str) -> list:
        helpers = []
        for pat in self.patterns:
            for m in pat.finditer(source_code):
                name = m.group(1)
                params = m.group(2) or ""
                helpers.append({
                    "start": m.start(),
                    "name": name,
                    "params": [p.strip() for p in params.split(",") if p.strip()],
                })
        seen = set()
        unique = []
        for h in helpers:
            key = (h["start"], h["name"])
            if key not in seen:
                seen.add(key)
                unique.append(h)
        return unique

    def map_from_file(self, file_path: str) -> list:
        with open(file_path, "rb") as f:
            src = f.read().decode("latin-1", errors="replace")
        return self.map_helpers(src)
