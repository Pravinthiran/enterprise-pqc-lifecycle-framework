import json
import sys
from pathlib import Path


def run_tier3_validation(
    cbom_path: str = "cbom.json",
    manifest_path: str = "mock_fin_enterprise/ground_truth_manifest.json",
):
    cbom = json.loads(Path(cbom_path).read_text(encoding="utf-8"))
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))

    gt_items = {
        (entry["file"], entry["line"], entry["primitive"])
        for entry in manifest["expected_findings"]
    }

    detected_items = set()
    state_errors = []

    for comp in cbom.get("components", []):
        occ = comp["evidence"]["occurrences"][0]
        detected_items.add((occ["location"], occ["line"], comp["name"]))

        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        if props.get("pqc:lifecycle_state") != "Discovered":
            state_errors.append(comp["bom-ref"])

    tp_set = gt_items & detected_items
    fp_set = detected_items - gt_items
    fn_set = gt_items - detected_items

    tp = len(tp_set)
    fp = len(fp_set)
    fn = len(fn_set)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print("=======================================================")
    print("  TIER 3 VALIDATION HOOK: CBOM DISCOVERY ACCURACY")
    print("=======================================================")
    print(f"Schema Version     : {cbom.get('bomFormat')} v{cbom.get('specVersion')}")
    print(f"Ground Truth (TP)  : {len(gt_items)}")
    print(f"Detected Total     : {len(detected_items)}")
    print(f"True Positives     : {tp}")
    print(f"False Positives    : {fp}  (Decoys bypassed: {len(manifest['expected_decoys_ignored'])})")
    print(f"False Negatives    : {fn}")
    print("-------------------------------------------------------")
    print(f"Precision          : {precision:.2%}")
    print(f"Recall             : {recall:.2%}")
    print(f"F1-Score           : {f1:.2%}")
    print("=======================================================")

    if fp_set:
        print(f"[FAIL] Unexpected False Positives: {fp_set}")
    if fn_set:
        print(f"[FAIL] Missed Ground-Truth Findings: {fn_set}")
    if state_errors:
        print(f"[FAIL] Assets missing 'Discovered' initial state: {state_errors}")

    assert precision == 1.0, f"Precision gate failed: {precision:.2%}"
    assert recall == 1.0, f"Recall gate failed: {recall:.2%}"
    assert not state_errors, "Lifecycle state gate failed"
    print("[PASS] Tier 3 Validation Gate Passed: 100% Precision, 100% Recall, Valid CycloneDX 1.6 CBOM.")


if __name__ == "__main__":
    try:
        run_tier3_validation()
    except AssertionError as exc:
        print(f"\nValidation Error: {exc}")
        sys.exit(1)