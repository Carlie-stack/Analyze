class XORDecryptor:
    def __init__(self, key: bytes = b"\x00"):
        self.key = key

    def set_key(self, key: bytes):
        if key:
            self.key = key

    def decrypt(self, data: bytes) -> bytes:
        if not self.key:
            return data
        out = bytearray(len(data))
        klen = len(self.key)
        for i, b in enumerate(data):
            out[i] = b ^ self.key[i % klen]
        return bytes(out)

    def decrypt_string(self, s: str, encoding="latin-1") -> str:
        raw = s.encode(encoding, errors="ignore")
        return self.decrypt(raw).decode(encoding, errors="ignore")

    @staticmethod
    def score_printable(data: bytes) -> float:
        if not data:
            return 0.0
        printable = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
        return printable / len(data)

    def brute_single_byte(self, data: bytes, top_n=5) -> list:
        results = []
        for k in range(256):
            dec = bytes(b ^ k for b in data)
            score = self.score_printable(dec)
            results.append((score, k, dec))
        results.sort(reverse=True, key=lambda x: x[0])
        return [
            {
                "key": f"0x{k:02x}",
                "score": round(s, 3),
                "preview": dec[:60].decode("latin-1", errors="replace"),
            }
            for s, k, dec in results[:top_n]
        ]

    def brute_multi_byte(self, data: bytes, max_key_len=4, top_n=5) -> list:
        results = []
        for klen in range(1, max_key_len + 1):
            best = None
            for base in range(256):
                key = bytes((base + i) & 0xFF for i in range(klen))
                dec = self.decrypt_with(data, key)
                score = self.score_printable(dec)
                if best is None or score > best[0]:
                    best = (score, key, dec)
            if best:
                results.append({
                    "key": best[1].hex(),
                    "score": round(best[0], 3),
                    "preview": best[2][:60].decode("latin-1", errors="replace"),
                })
        results.sort(reverse=True, key=lambda x: x["score"])
        return results[:top_n]

    @staticmethod
    def decrypt_with(data: bytes, key: bytes) -> bytes:
        if not key:
            return data
        klen = len(key)
        return bytes(b ^ key[i % klen] for i, b in enumerate(data))
