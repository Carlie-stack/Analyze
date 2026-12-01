import re


class StringExtractor:
    def __init__(self, min_length=8,
                 include_single_quote=True,
                 include_long_bracket=True,
                 read_as_bytes=True):
        self.min_length = min_length
        self.include_single_quote = include_single_quote
        self.include_long_bracket = include_long_bracket
        self.read_as_bytes = read_as_bytes

    def _build_pattern(self):
        parts = [r'"(?:[^"\\]|\\.)*"']
        if self.include_single_quote:
            parts.append(r"'(?:[^'\\]|\\.)*'")
        if self.include_long_bracket:
            parts.append(r"\[\[(.*?)\]\]")
        return re.compile("|".join(parts), re.DOTALL)

    def extract_blobs(self, source_code: str) -> list:
        pattern = self._build_pattern()
        blobs = []
        for m in pattern.finditer(source_code):
            content = m.group(0)
            if len(content) < self.min_length:
                continue
            blobs.append({
                "start": m.start(),
                "length": len(content),
                "content": content,
                "raw_bytes": content.encode("latin-1", errors="replace"),
            })
        return blobs

    def extract_from_file(self, file_path: str) -> list:
        mode = "rb" if self.read_as_bytes else "r"
        kwargs = {} if self.read_as_bytes else {
            "encoding": "latin-1", "errors": "replace"
        }
        with open(file_path, mode, **kwargs) as f:
            data = f.read()
        if self.read_as_bytes:
            data = data.decode("latin-1", errors="replace")
        return self.extract_blobs(data)
