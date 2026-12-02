import base64


class BaseDecoder:
    def decode_auto(self, data: bytes) -> dict:
        from .encoding_detector import EncodingDetector
        det = EncodingDetector().detect(data)
        enc = det["encoding"]
        result = {"encoding": enc, "confidence": det["confidence"],
                  "decoded": None, "error": None}
        try:
            if enc == "base64":
                padded = data + b"=" * (-len(data) % 4)
                result["decoded"] = base64.b64decode(padded)
            elif enc == "base85":
                result["decoded"] = base64.b85decode(data)
            elif enc == "hex":
                result["decoded"] = bytes.fromhex(
                    data.decode("ascii", errors="replace")
                )
        except Exception as e:
            result["error"] = str(e)
        return result
