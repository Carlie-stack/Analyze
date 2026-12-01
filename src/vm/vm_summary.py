from .bytecode_parser import LuaBytecodeParser
from .constant_extractor import ConstantExtractor
from .opcode_histogram import OpcodeHistogram
from .dispatcher_finder import DispatcherFinder


class VMSummary:
    def summarize(self, bytecode: bytes) -> dict:
        parser = LuaBytecodeParser(bytecode)
        header = parser.parse_header()
        if "error" in header:
            return {"error": header["error"], "magic": bytecode[:8].hex()}
        strings = parser.parse_strings()
        instructions = parser.read_instructions()
        constants = ConstantExtractor().extract(strings)
        histogram = OpcodeHistogram(
            LuaBytecodeParser.LUA51_OPCODES
        ).analyze_instructions(instructions)
        dispatchers = DispatcherFinder().find(instructions)
        return {
            "header": header,
            "instruction_count": len(instructions),
            "opcode_histogram": histogram,
            "dispatcher_candidates": dispatchers,
            "constant_summary": {
                "num_strings": len(constants["strings"]),
                "num_numbers": len(constants["numbers"]),
                "suspected_opcode_tables": constants["suspected_opcode_tables"],
            },
            "string_constants_sample": constants["strings"][:30],
            "interpretation": self._interpret(constants, histogram),
        }

    def _interpret(self, constants: dict, histogram: dict) -> list:
        hints = []
        joined = " ".join(constants["strings"]).lower()
        if "http" in joined:
            hints.append("network access")
        if "loadstring" in joined or "load(" in joined:
            hints.append("dynamic code loading")
        if "bit32" in joined or "bxor" in joined:
            hints.append("bitwise operations (likely XOR/checksum)")
        if "game" in joined or "player" in joined:
            hints.append("Roblox/Luau game hook")
        if "string." in joined or "table." in joined:
            hints.append("string/table manipulation")
        if constants["suspected_opcode_tables"]:
            hints.append(
                f"{len(constants['suspected_opcode_tables'])} opcode table candidate(s)"
            )
        dist = histogram.get("distribution", {})
        if dist:
            top = list(dist.items())[:3]
            hints.append(
                "dominant opcodes: " + ", ".join(
                    f"{k}({v['percent']}%)" for k, v in top
                )
            )
        return hints or ["no obvious semantic hint"]
