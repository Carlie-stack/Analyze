import re


class CFFRebuilder:
    def __init__(self):
        self.branches = []
        self.state_pattern = re.compile(
            r"if\s+d\s*(==|>=|<=|>|<)\s*(0x[0-9a-fA-F]+|\d+)"
        )
        self.goto_pattern = re.compile(
            r"d\s*=\s*(0x[0-9a-fA-F]+|\d+)"
        )

    def analyze_branches(self, source_code: str) -> list:
        self.branches.clear()
        for m in self.state_pattern.finditer(source_code):
            self.branches.append({
                "type": "condition",
                "op": m.group(1),
                "value": m.group(2),
                "start": m.start(),
            })
        for m in self.goto_pattern.finditer(source_code):
            self.branches.append({
                "type": "state_assign",
                "value": m.group(1),
                "start": m.start(),
            })
        return self.branches

    def summary(self) -> dict:
        states = set()
        for b in self.branches:
            if b["type"] == "state_assign":
                states.add(b["value"])
        return {
            "total_branches": len(self.branches),
            "unique_states": sorted(states),
            "branch_types": {
                "condition": sum(1 for b in self.branches
                                 if b["type"] == "condition"),
                "state_assign": sum(1 for b in self.branches
                                    if b["type"] == "state_assign"),
            },
        }
