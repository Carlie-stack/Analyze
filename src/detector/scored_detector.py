class ScoredDetector:
    def __init__(self, signatures: dict):
        self.signatures = signatures

    def score(self, source: str) -> dict:
        scores = {}
        for version, sig in self.signatures.items():
            s = 0.0
            detail = []
            header = sig.get("header", "")
            if header and header in source:
                s += 50
                detail.append(("header", 50))
            for ind in sig.get("indicators", []):
                if ind in source:
                    s += 5
                    detail.append((ind, 5))
            for mk in sig.get("vm_markers", []):
                if mk in source:
                    s += 8
                    detail.append((mk, 8))
            scores[version] = {"score": s, "detail": detail}
        best = max(scores.items(), key=lambda x: x[1]["score"],
                   default=(None, None))
        best_score = best[1]["score"] if best[1] else 0
        return {
            "best_match": best[0],
            "score": best_score,
            "confidence": self._confidence(best_score),
            "all": scores,
        }

    @staticmethod
    def _confidence(score: float) -> str:
        if score >= 50:
            return "high"
        if score >= 20:
            return "medium"
        if score >= 5:
            return "low"
        return "no-match"
