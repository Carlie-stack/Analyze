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
from tracer.vm_tracer import VMTracer
from tracer.context_tracer import ContextTracer
from reporter.report_generator import ReportGenerator
from reporter.knowledge_base import KnowledgeBase
from vm.vm_summary import VMSummary

from inspector.entropy_map import EntropyMap
from inspector.string_indexer import StringIndexer
from inspector.hex_viewer import HexViewer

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
    previews = []
    for i, blob in enumerate(blobs[:10]):
        candidates = dec.brute_single_byte(blob["raw_bytes"], top_n=3)
        previews.append({
            "blob_index": i,
            "length": blob["length"],
            "candidates": candidates,
        })
    print(f"Decrypt previews (first 10 blobs): {len(previews)}")

    report = {
        "file": str(path),
        "blobs": [{"start": b["start"], "length": b["length"]} for b in blobs],
        "markers": dispatches,
        "helpers": helpers,
        "key_candidates": keys[:32],
        "decrypt_previews": previews,
    }
    saved = ReportGenerator().save_json("extract", report)
    print(f"Report saved: {saved}")


def cmd_trace(args):
    try:
        from sandbox.luau_harness import LuauHarness
        LuauHarness()
    except RuntimeError as e:
        print(f"Trace skipped: {e}")
        return
    except ImportError as e:
        print(f"Trace skipped: missing dependency ({e})")
        return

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

    raw_data = path.read_bytes()
    src = raw_data.decode("latin-1", errors="replace")

    fp = FileFingerprint().analyze(str(path))
    print(f"[1/10] Fingerprint: {fp['magic']} | entropy={fp['entropy']} | {fp['size']}B")

    detector = MoonVeilDetector()
    versions = detector.signatures.get("moonveil", {}).get("versions", {})
    det = ScoredDetector(versions).score(src)
    print(f"[2/10] Detection: {det['best_match']} ({det['confidence']})")

    ent_map = EntropyMap().analyze(raw_data)
    print(f"[3/10] Entropy Map: avg={ent_map['average_entropy']} "
          f"| high_blocks={len(ent_map['high_entropy_blocks'])}")

    regions = RegionMapper().map(src)
    print(f"[4/10] Regions: {regions['summary']}")

    idx = StringIndexer().extract(raw_data)
    print(f"[5/10] String Indexer: ascii={idx['total_ascii_strings']} "
          f"| base85_candidates={idx['total_base85_candidates']}")

    hex_preview = HexViewer().view(raw_data, offset=0, length=64)
    print(f"[6/10] Hex Preview (Top 64 bytes):\n{hex_preview}")

    from decoder.encoding_detector import EncodingDetector
    from decoder.base_decoder import BaseDecoder
    enc_detector = EncodingDetector()
    decoder = BaseDecoder()
    decoded_results = []
    
    for i, blob in enumerate(idx.get("base85_blobs", [])[:5]):
        blob_bytes = raw_data[blob["offset"]:blob["offset"] + blob["length"]]
        enc = enc_detector.detect(blob_bytes)
        dec = decoder.decode_auto(blob_bytes)
        
        decoded_results.append({
            "blob_index": i,
            "offset": blob["offset"],
            "length": blob["length"],
            "encoding": enc["encoding"],
            "confidence": enc["confidence"],
            "decoded_size": len(dec["decoded"]) if dec["decoded"] else 0,
            "decoded_magic": (dec["decoded"][:8].hex()
                              if dec["decoded"] else None),
            "preview": (dec["decoded"][:120].decode("latin-1", errors="replace")
                        if dec["decoded"] else None),
        })
        
    print(f"[7/10] Base85 Decodes tested: {len(decoded_results)}")

    kb = KnowledgeBase()
    kb.add_sample(fp, det, regions, entropy_info=ent_map, string_info=idx)
    print(f"[8/10] Knowledge base updated")

    report = {
        "fingerprint": fp,
        "detection": det,
        "entropy_map": ent_map,
        "regions": regions,
        "string_index": idx,
        "decoded_results": decoded_results,
        "hex_preview": hex_preview,
    }
    
    saved = ReportGenerator().save_json("analyze", report)
    print(f"[9/10] Report saved: {saved}")
    
    print(f"[10/10] Done.")


def cmd_vm(args):
    path = Path(args.file)
    if not path.exists():
        print(f"File not found: {path}")
        return

    data = path.read_bytes()
    summary = VMSummary().summarize(data)
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    saved = ReportGenerator().save_json("vm", summary)
    print(f"VM report saved: {saved}")

    if "header" in summary:
        sha = FileFingerprint().analyze(str(path))["sha256"]
        kb = KnowledgeBase()
        kb.record_vm(sha, summary)
        print("Knowledge base updated with VM analysis")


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

    p_vm = sub.add_parser("vm")
    p_vm.add_argument("file")
    p_vm.set_defaults(func=cmd_vm)

    p_full = sub.add_parser("full")
    p_full.add_argument("file")
    p_full.set_defaults(func=cmd_full)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
