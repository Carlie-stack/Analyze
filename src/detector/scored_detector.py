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
                    s += 8
                    detail.append((ind, 8))

            for mk in sig.get("vm_markers", []):
                if mk in source:
                    s += 10
                    detail.append((mk, 10))

            scores[version] = {"score": s, "detail": detail}

        if not scores or max(s["score"] for s in scores.values()) < 5:
            fb_inds = [
                "local function m(i,j,k)",
                "bit32.band",
                "g.L[0x",
                "g.L[-0x",
                "while true do",
            ]
            fb_mks = ["g:O(", "g:M(", "g:N("]

            s = 0.0
            detail = []
            for ind in fb_inds:
                if ind in source:
                    s += 5
                    detail.append((ind, 5))
            for mk in fb_mks:
                if mk in source:
                    s += 8
                    detail.append((mk, 8))

            if s > 0:
                scores["fallback-unknown"] = {"score": s, "detail": detail}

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
