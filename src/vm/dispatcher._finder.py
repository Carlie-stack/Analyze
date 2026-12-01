class DispatcherFinder:
    def find(self, instructions: list) -> list:
        candidates = []
        for i, instr in enumerate(instructions):
            op = instr & 0x3F
            # FORLOOP (Lua 5.1 opcode 27), JMP (22), TEST (24)
            if op in (22, 24, 27):
                candidates.append({
                    "index": i,
                    "opcode": op,
                    "context": instructions[max(0,i-2):i+3],
                })
        return candidates
