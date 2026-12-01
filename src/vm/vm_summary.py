class VMSummary:
    def summarize(self, bytecode: bytes) -> dict:
        parser = LuaBytecodeParser(bytecode)
        header = parser.parse_header()
        if "error" in header:
            return header
        strings = parser.parse_strings()
        constants = ConstantExtractor().extract(strings)
        return {
            "header": header,
            "string_constants": strings[:50],
            "constant_summary": {
                "num_strings": len(constants["strings"]),
                "num_numbers": len(constants["numbers"]),
                "suspected_opcode_tables": constants["suspected_opcode_tables"][:3],
            },
            "interpretation": self._interpret(constants),
        }

    def _interpret(self, constants):
        hints = []
        s = " ".join(constants["strings"])
        if "http" in s: hints.append("network access")
        if "loadstring" in s or "load(" in s: hints.append("dynamic code loading")
        if "bit32" in s: hints.append("bitwise operations (XOR/checksum)")
        if "game" in s or "Player" in s: hints.append("Roblox/Luau game hook")
        if constants["suspected_opcode_tables"]:
            hints.append(f"{len(constants['suspected_opcode_tables'])} opcode table candidate(s)")
        return hints or ["no obvious semantic hint"]
