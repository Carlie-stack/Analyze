from collections import Counter, defaultdict


class VMTracer:
    def __init__(self):
        self.op_counts = Counter()
        self.event_types = Counter()
        self.transitions = defaultdict(Counter)
        self._last_op = None

    def analyze(self, trace_entries: list) -> dict:
        self.op_counts.clear()
        self.event_types.clear()
        self.transitions.clear()
        self._last_op = None
        for entry in trace_entries:
            etype = entry.get("t", "unknown")
            self.event_types[etype] += 1
            if etype == "call":
                payload = entry.get("p", {})
                key = payload.get("key", "unknown")
                self.op_counts[key] += 1
                if self._last_op is not None:
                    self.transitions[self._last_op][key] += 1
                self._last_op = key
        return {
            "total_events": len(trace_entries),
            "event_types": dict(self.event_types),
            "op_counts": dict(self.op_counts.most_common()),
            "top_transitions": {
                k: dict(v.most_common(5))
                for k, v in self.transitions.items()
            },
        }

    def build_opcode_table(self, trace_entries: list) -> dict:
        table = {}
        for entry in trace_entries:
            if entry.get("t") == "call":
                payload = entry.get("p", {})
                key = payload.get("key")
                if key is not None:
                    table.setdefault(key, []).append(entry.get("ts"))
        return table
