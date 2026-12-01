import argparse
import json
from pathlib import Path

from fingerprint.file_fingerprint import FileFingerprint
from detector.moonveil_detector import MoonVeilDetector
from detector.scored_detector import ScoredDetector
from extractor.string_extractor import StringExtractor
from extractor.dispatcher_locator import DispatcherLocator
from extractor.helper_mapper import HelperMapper
from mapper.region_mapper import RegionMapper
from decryptor.key_hunter import KeyHunter
from decryptor.xor_decryptor import XORDecryptor
from decryptor.verified_decryptor import VerifiedDecryptor
from tracer.vm_tracer import VMTracer
from tracer.context_tracer import ContextTracer
from reporter.report_generator import ReportGenerator
from reporter.knowledge_base import KnowledgeBase


def cmd_detect(args):
    detector = MoonVeilDetector()
    result = detector.detect_file(args.file)
    src = Path(args.file).read_bytes().decode("latin-1", errors="replace")
    versions = detector.signatures.get("moonveil", {}).get("versions", {})
    scored = ScoredDetector(versions).score(src)
    print(json.dumps({"basic": result, "scored": scored},
                     indent=2, ensure_ascii=False))
    ReportGenerator().save_json("detect", {"basic": result, "scored": scored})


def cmd_extract(args):
    path = Path(args.file)
    if not path.exists():
        print(f"File not found: {path}")
        return

    extractor = StringExtractor()
    blobs = extractor.extract_from_file(str(path))
    print(f"String blobs: {len(blobs)}")

    locator = DispatcherLocator()
    dispatches = locator.locate_in_file(str(path))
    print(f"Dispatch/loop/call markers: {len(dispatches)}")

    mapper = HelperMapper()
    helpers = mapper.map_from_file(str(path))
    print(f"Helper functions: {len(helpers)}")

    src = path.read_bytes().decode("latin-1", errors="replace")
    hunter = KeyHunter()
    keys = hunter.find_candidates(src)
    print(f"XOR key candidates: {len(keys)}")

    dec = XORDecryptor()
    decrypt_previews = []
    for i, blob in enumerate(blobs[:10]):
        raw = blob["raw_bytes"]
        candidates = dec.brute_single_byte(raw, top_n=3)
        decrypt_previews.append({
            "blob_index": i,
            "length": blob["length"],
            "candidates": candidates,
        })
    print(f"Decrypt previews (first 10 blobs): {len(decrypt_previews)}")

    report = {
        "file": str(path),
        "blobs": [{"start": b["start"], "length": b["length"]} for b in blobs],
        "markers": dispatches,
        "helpers": helpers,
        "key_candidates": keys[:32],
        "decrypt_previews": decrypt_previews,
    }
    saved = ReportGenerator().save_json("extract", report)
    print(f"Report saved: {saved}")


def cmd_trace(args):
    entries = []
    trace_path = Path(args.trace_file)
    if trace_path.exists():
        with open(trace_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    report = {
        "vm_tracer": VMTracer().analyze(entries),
        "context_tracer": ContextTracer().analyze(entries),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    ReportGenerator().save_json("trace", report)


def cmd_analyze(args):
    path = Path(args.file)
    if not path.exists():
        print(f"File not found: {path}")
        return

    fp = FileFingerprint().analyze(str(path))
    print(f"[1/7] Fingerprint: {fp['magic']} | entropy={fp['entropy']} | {fp['size']}B")

    src = path.read_bytes().decode("latin-1", errors="replace")

    detector = MoonVeilDetector()
    versions = detector.signatures.get("moonveil", {}).get("versions", {})
    det = ScoredDetector(versions).score(src)
    print(f"[2/7] Detection: {det['best_match']} ({det['confidence']})")

    regions = RegionMapper().map(src)
    print(f"[3/7] Regions: {regions['summary']}")

    print(f"[4/7] Priority targets: {len(regions['priority_targets'])}")
    for t in regions["priority_targets"][:3]:
        print(f"       offset={t['start']} len={t['length']} ({t['reason']})")

    dec = VerifiedDecryptor()
    dec_results = []
    for t in regions["priority_targets"][:3]:
        blob = src[t["start"]:t["end"]].encode("latin-1", errors="replace")
        for cand in XORDecryptor().brute_single_byte(blob, top_n=3):
            key_byte = int(cand["key"], 16)
            plain = XORDecryptor.decrypt_with(blob, bytes([key_byte]))
            v = dec.verify(plain)
            if v["looks_like_lua"]:
                dec_results.append({"key": cand["key"], **v})
    print(f"[5/7] Verified decrypt candidates: {len(dec_results)}")

    kb = KnowledgeBase()
    kb.add_sample(fp, det, regions)
    for r in dec_results:
        kb.record_key(fp["sha256"], r["key"], True)
    print(f"[6/7] Knowledge base updated")

    ReportGenerator().save_json("analyze", {
        "fingerprint": fp,
        "detection": det,
        "regions": regions,
        "decrypt": dec_results,
    })
    print(f"[7/7] Report saved")


def cmd_full(args):
    cmd_detect(args)
    cmd_extract(args)
    cmd_analyze(args)


def main():
    parser = argparse.ArgumentParser(description="MoonVeil analysis toolkit")
    sub = parser.add_subparsers(dest="command", required=True)

    p_detect = sub.add_parser("detect")
    p_detect.add_argument("file")
    p_detect.set_defaults(func=cmd_detect)

    p_extract = sub.add_parser("extract")
    p_extract.add_argument("file")
    p_extract.set_defaults(func=cmd_extract)

    p_trace = sub.add_parser("trace")
    p_trace.add_argument("trace_file")
    p_trace.set_defaults(func=cmd_trace)

    p_analyze = sub.add_parser("analyze")
    p_analyze.add_argument("file")
    p_analyze.set_defaults(func=cmd_analyze)

    p_full = sub.add_parser("full")
    p_full.add_argument("file")
    p_full.set_defaults(func=cmd_full)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
