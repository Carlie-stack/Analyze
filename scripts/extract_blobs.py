import base64
import sys
from pathlib import Path


def find_blobs(data: bytes, min_len=500):
    in_string = False
    escape = False
    start = None
    blobs = []
    i = 0
    while i < len(data):
        ch = data[i:i+1]
        if in_string:
            if escape:
                escape = False
            elif ch == b"\\":
                escape = True
            elif ch == b'"':
                in_string = False
                length = i - start - 1
                if length >= min_len:
                    blobs.append({
                        "start": start + 1,
                        "length": length,
                        "content": data[start + 1:i],
                    })
        else:
            if ch == b'"':
                in_string = True
                start = i
        i += 1
    return blobs


def try_decode_base85(raw: bytes):
    variants = ["b85decode", "a85decode"]
    for name in variants:
        try:
            if name == "b85decode":
                return name, base64.b85decode(raw)
            else:
                return name, base64.a85decode(raw, adobe=False)
        except Exception:
            continue
    return None, None


def main(path: str):
    data = Path(path).read_bytes()
    blobs = find_blobs(data)
    print(f"Found {len(blobs)} blob(s) >= 500 bytes")
    out_dir = Path("output/decrypted")
    out_dir.mkdir(parents=True, exist_ok=True)

    for i, blob in enumerate(blobs):
        raw = blob["content"]
        print(f"\n[{i}] offset={blob['start']} length={blob['length']}")
        print(f"    printable_ratio={sum(1 for b in raw if 32 <= b < 127) / max(len(raw),1):.3f}")

        name, decoded = try_decode_base85(raw)
        if decoded is None:
            print("    decode: failed (not base85)")
            continue

        print(f"    decoded with: {name}")
        print(f"    decoded_size: {len(decoded)}")
        print(f"    magic_hex: {decoded[:8].hex()}")
        print(f"    is_lua: {decoded.startswith(b'\x1bLua')}")

        out_path = out_dir / f"blob{i}.luac"
        out_path.write_bytes(decoded)
        print(f"    saved: {out_path}")

        if decoded.startswith(b"\x1bLua"):
            print("    STATUS: valid Lua bytecode, ready for cmd_vm")
        else:
            print("    STATUS: decoded but not Lua bytecode (extra layer?)")

    print("\nDone. Check output/decrypted/")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python scripts/extract_blobs.py <file.lua.txt>")
        sys.exit(1)
    main(sys.argv[1])
