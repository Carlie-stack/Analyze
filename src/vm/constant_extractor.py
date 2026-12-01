class ConstantExtractor:
    def extract(self, constants: list) -> dict:
        numbers = [c for c in constants if isinstance(c, (int, float))]
        strings = [c for c in constants if isinstance(c, str)]
        opcode_tables = self._find_arrays(numbers)
        return {
            "numbers": numbers[:100],
            "strings": strings[:100],
            "suspected_opcode_tables": opcode_tables[:5],
        }

    def _find_arrays(self, nums: list) -> list:
        arrays = []
        current = []
        for n in nums:
            if isinstance(n, int) and 0 <= n < 256:
                current.append(n)
            else:
                if len(current) >= 8:
                    arrays.append(current)
                current = []
        if len(current) >= 8:
            arrays.append(current)
        return arrays
