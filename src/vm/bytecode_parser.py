class LuaBytecodeParser:
    HEADER_MAGIC = b"\x1bLua"

    LUA51_OPCODES = [
        "MOVE", "LOADK", "LOADBOOL", "LOADNIL", "GETUPVAL",
        "GETGLOBAL", "GETTABLE", "SETGLOBAL", "SETUPVAL", "SETTABLE",
        "NEWTABLE", "SELF", "ADD", "SUB", "MUL", "DIV",
        "MOD", "POW", "UNM", "NOT", "LEN", "CONCAT",
        "JMP", "EQ", "LT", "LE", "TEST", "TESTSET",
        "CALL", "TAILCALL", "RETURN", "FORLOOP", "FORPREP",
        "TFORLOOP", "SETLIST", "CLOSE", "CLOSURE", "VARARG",
    ]

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def parse_header(self) -> dict:
        if not self.data.startswith(self.HEADER_MAGIC):
            return {"error": "not a Lua bytecode"}
        self.pos = 4
        if self.pos >= len(self.data):
            return {"error": "truncated header"}
        version = self.data[self.pos]; self.pos += 1
        fmt = self.data[self.pos]; self.pos += 1
        endian = "little" if self.data[self.pos] == 1 else "big"
        self.pos += 1
        size_int = self.data[self.pos]; self.pos += 1
        size_size_t = self.data[self.pos]; self.pos += 1
        size_instr = self.data[self.pos]; self.pos += 1
        size_num = self.data[self.pos]; self.pos += 1
        is_integral = self.data[self.pos]; self.pos += 1
        return {
            "version": version,
            "format": fmt,
            "endian": endian,
            "size_int": size_int,
            "size_size_t": size_size_t,
            "size_instr": size_instr,
            "size_num": size_num,
            "integral": bool(is_integral),
        }

    def parse_strings(self, limit=200) -> list:
        try:
            count = self._read_size_t()
        except IndexError:
            return []
        strings = []
        for _ in range(min(count, limit)):
            try:
                length = self._read_size_t()
            except IndexError:
                break
            if length == 0:
                strings.append(None)
                continue
            raw = self.data[self.pos:self.pos + length - 1]
            self.pos += length
            strings.append(raw.decode("latin-1", errors="replace"))
        return strings

    def read_instructions(self, limit=10000) -> list:
        if self.pos >= len(self.data):
            return []
        try:
            count = self._read_size_t()
        except IndexError:
            return []
        instrs = []
        for _ in range(min(count, limit)):
            if self.pos + 4 > len(self.data):
                break
            val = int.from_bytes(self.data[self.pos:self.pos + 4], "little")
            self.pos += 4
            instrs.append(val)
        return instrs

    def _read_size_t(self) -> int:
        if self.pos + 4 > len(self.data):
            raise IndexError
        val = int.from_bytes(self.data[self.pos:self.pos + 4], "little")
        self.pos += 4
        return val
