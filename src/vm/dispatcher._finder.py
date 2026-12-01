class DispatcherFinder:
    CANDIDATE_OPS = {22, 24, 27}

    def find(self, instructions: list) -> list:
        candidates = []
        for i, instr in enumerate(instructions):
            op = instr & 0x3F
            if op in self.CANDIDATE_OPS:
                candidates.append({
                    "index": i,
                    "opcode": op,
                    "context": instructions[max(0, i - 2):i + 3],
                })
        return candidates[:50]
