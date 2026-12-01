import re


class VerifiedDecryptor:
    LUA_HINTS = [
        r"\blocal\b", r"\bfunction\b", r"\breturn\b",
        r"\bend\b", r"\bif\b", r"\bthen\b",
        r"\bprint\s*\(", r"\bstring\.",
    ]

    def verify(self, plaintext: bytes) -> dict:
        text = plaintext.decode("latin-1", errors="replace")
        hits = sum(1 for h in self.LUA_HINTS if re.search(h, text))
        printable = sum(1 for b in plaintext
                        if 32 <= b < 127 or b in (9, 10, 13))
        ratio = printable / max(len(plaintext), 1)
        return {
            "lua_keyword_hits": hits,
            "printable_ratio": round(ratio, 3),
            "looks_like_lua": hits >= 3 and ratio > 0.85,
            "sample": text[:120],
        }
