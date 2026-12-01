import struct

class LuaBytecodeParser:
    HEADER_MAGIC = b"\x1bLua"

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def parse_header(self) -> dict:
        if not self.data.startswith(self.HEADER_MAGIC):
            return {"error": "not a Lua bytecode"}
        self.pos = 4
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

    def parse_strings(self) -> list:
        count = self._read_size_t()
        strings = []
        for _ in range(count):
            length = self._read_size_t()
            if length == 0:
                strings.append(None)
                continue
            raw = self.data[self.pos:self.pos + length - 1]
            self.pos += length
            strings.append(raw.decode("latin-1", errors="replace"))
        return strings

    def _read_size_t(self) -> int:
        val = 0
        for i in range(4):
            b = self.data[self.pos]; self.pos += 1
            val |= b << (8 * i)
        return val
