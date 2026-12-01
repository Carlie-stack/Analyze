class ConstantExtractor:
    def extract(self, constants: list) -> dict:
        numbers = [c for c in constants if isinstance(c, (int, float))]
        strings = [c for c in constants if isinstance(c, str)]
        large_int_arrays = self._find_arrays(numbers)
        return {
            "numbers": numbers,
            "strings": strings,
            "suspected_opcode_tables": large_int_arrays,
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
