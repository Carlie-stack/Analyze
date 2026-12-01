import yaml
from pathlib import Path


class OpcodeBuilder:
    def __init__(self, output_path="config/vm_opcodes.yaml"):
        self.output_path = Path(output_path)

    def save(self, opcode_table: dict):
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.output_path, "w", encoding="utf-8") as f:
            yaml.safe_dump({"opcodes": opcode_table}, f, sort_keys=True)

    def load(self) -> dict:
        if not self.output_path.exists():
            return {}
        with open(self.output_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        return data.get("opcodes", {})
