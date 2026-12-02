class HexViewer:
    def __init__(self, bytes_per_line=16):
        self.bytes_per_line = bytes_per_line

    def view(self, data: bytes, offset: int = 0, length: int = 128) -> str:
        if not data:
            return ""

        chunk = data[offset:offset + length]
        lines = []

        for i in range(0, len(chunk), self.bytes_per_line):
            block = chunk[i:i + self.bytes_per_line]
            current_offset = offset + i
            
            
            hex_part = " ".join(f"{b:02x}" for b in block)
            hex_part = hex_part.ljust(self.bytes_per_line * 3 - 1)

            
            ascii_part = "".join(
                chr(b) if 32 <= b < 127 else "." for b in block
            )

            lines.append(f"{current_offset:08x}  {hex_part}  |{ascii_part}|")

        return "\n".join(lines)
