import json
from pathlib import Path


class IPCBridge:
    def __init__(self, trace_file: str):
        self.trace_file = Path(trace_file)

    def write_trace(self, trace: list):
        self.trace_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.trace_file, "w", encoding="utf-8") as f:
            for entry in trace:
                f.write(json.dumps(entry) + "\n")

    def read_trace(self) -> list:
        if not self.trace_file.exists():
            return []
        entries = []
        with open(self.trace_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    entries.append(json.loads(line))
        return entries
