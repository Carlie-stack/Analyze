import re


class DispatcherLocator:
    def __init__(self):
        self.dispatch_pattern = re.compile(
            r"g\.L\[\s*(?:0x[0-9a-fA-F]+|\d+)\s*\]"
            r"(?:\s*or\s*g:[A-Za-z]\()?"
        )
        self.loop_pattern = re.compile(r"while\s+true\s+do")
        self.direct_call = re.compile(r"g:[A-Za-z]\(")

    def locate(self, source_code: str) -> list:
        results = []
        for m in self.dispatch_pattern.finditer(source_code):
            results.append({
                "type": "dispatch",
                "start": m.start(),
                "snippet": m.group(0),
            })
        for m in self.loop_pattern.finditer(source_code):
            results.append({
                "type": "loop",
                "start": m.start(),
                "snippet": m.group(0),
            })
        for m in self.direct_call.finditer(source_code):
            results.append({
                "type": "call",
                "start": m.start(),
                "snippet": m.group(0),
            })
        return results

    def locate_in_file(self, file_path: str) -> list:
        with open(file_path, "rb") as f:
            src = f.read().decode("latin-1", errors="replace")
        return self.locate(src)
