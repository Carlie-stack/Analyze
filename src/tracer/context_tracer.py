from collections import Counter


class ContextTracer:
    def analyze(self, entries: list) -> dict:
        timeline = []
        for e in entries:
            timeline.append({
                "t": e.get("t"),
                "key": e.get("p", {}).get("key"),
                "ts": e.get("ts"),
            })
        op_seq = [t["key"] for t in timeline if t["t"] == "call"]
        pairs = Counter(zip(op_seq, op_seq[1:]))
        return {
            "event_count": len(entries),
            "timeline_sample": timeline[:50],
            "opcode_sequence": op_seq[:100],
            "opcode_freq": dict(Counter(op_seq).most_common(20)),
            "transitions": {
                f"{a}->{b}": c for (a, b), c in pairs.most_common(20)
            },
            "suggested_opcodes": self._suggest(op_seq),
        }

    @staticmethod
    def _suggest(op_seq):
        freq = Counter(op_seq)
        return [
            {"op_id": op, "hits": c, "guess": f"OP_{i}"}
            for i, (op, c) in enumerate(freq.most_common())
        ]
