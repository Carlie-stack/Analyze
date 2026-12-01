from collections import Counter

class OpcodeHistogram:
    def __init__(self, lua51_opcodes: list):
        self.opcodes = lua51_opcodes

    def analyze_instructions(self, instructions: list) -> dict:
        freq = Counter()
        for instr in instructions:
            op = instr & 0x3F
            if op < len(self.opcodes):
                freq[self.opcodes[op]] += 1
            else:
                freq[f"UNKNOWN_{op}"] += 1
        total = sum(freq.values())
        return {
            "total": total,
            "distribution": {
                k: {"count": v, "percent": round(100 * v / total, 2)}
                for k, v in freq.most_common()
            },
        }
