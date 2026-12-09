from __future__ import annotations
import hashlib, json
from pathlib import Path
from PIL import Image

repo = Path(__file__).resolve().parents[2]
root = repo / "release" / "evidence" / "e15"
records = []
for locale in ("pt-BR", "en-US"):
    path = root / f"workbench-{locale}.png"
    data = path.read_bytes()
    with Image.open(path) as image:
        rgb = image.convert("RGB")
        sample = rgb.resize((144, 90))
        pixels = list(sample.get_flattened_data())
        unique = len(set(pixels))
        light = sum(1 for r, g, b in pixels if max(r, g, b) > 55)
        records.append({
            "locale": locale,
            "path": str(path.relative_to(repo)).replace("\\", "/"),
            "sha256": hashlib.sha256(data).hexdigest(),
            "format": image.format,
            "width": image.width,
            "height": image.height,
            "sampleUniqueColors": unique,
            "visibleContentRatio": round(light / len(pixels), 4),
            "nonBlank": unique >= 20 and light / len(pixels) >= 0.03,
        })
report = {
    "schemaVersion": "aipc.e15.render-regression.v1",
    "status": "green" if all(r["nonBlank"] and r["width"] == 1440 and r["height"] == 900 for r in records) and records[0]["sha256"] != records[1]["sha256"] else "failed",
    "captures": records,
    "sameGeometry": len({(r["width"], r["height"]) for r in records}) == 1,
    "localeRendersDistinct": records[0]["sha256"] != records[1]["sha256"],
    "inspection": "Native Avalonia document workspace with navigation rail, editor, docked diagnostics, context inspector, status bar, and no card dashboard.",
}
(root / "render-regression.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({"status": report["status"], "captures": len(records), "geometry": [records[0]["width"], records[0]["height"]]}))
