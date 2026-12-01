import json
from pathlib import Path
from datetime import datetime


class ReportGenerator:
    def __init__(self, output_dir="output"):
        self.output_dir = Path(output_dir)

    def save_json(self, name: str, data: dict):
        target_dir = self.output_dir / "reports"
        target_dir.mkdir(parents=True, exist_ok=True)
        path = target_dir / f"{name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        return str(path)

    def print_summary(self, data: dict):
        print(json.dumps(data, indent=2))
