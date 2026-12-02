import re


class StringIndexer:
    def __init__(self, min_length=10):
        self.min_length = min_length
        self.ascii_pattern = re.compile(
            rb"[\x20-\x7E]{" + str(min_length).encode() + rb",}"
        )
        self.base85_pattern = re.compile(
            rb"[\x21-\x7E]{" + str(min_length).encode() + rb",}"
        )

    def extract(self, data: bytes) -> dict:
        ascii_strings = []
        base85_candidates = []

        for match in self.ascii_pattern.finditer(data):
            s = match.group().decode("ascii")
            ascii_strings.append({
                "offset": match.start(),
                "length": len(s),
                "value": s[:50] + ("..." if len(s) > 50 else "")
            })

        for match in self.base85_pattern.finditer(data):
            s = match.group().decode("ascii", errors="replace")

            if any(c in s for c in "{}|~^") and len(s) > 100:
                is_lua = any(kw in s for kw in ["function", "local", "return", "end"])
                if not is_lua:
                    base85_candidates.append({
                        "offset": match.start(),
                        "length": len(s),
                        "preview": s[:50] + "..."
                    })

        return {
            "total_ascii_strings": len(ascii_strings),
            "total_base85_candidates": len(base85_candidates),
            "base85_blobs": base85_candidates[:10],
            "ascii_sample": ascii_strings[:20]
        }
