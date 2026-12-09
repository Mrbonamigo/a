from __future__ import annotations

import hashlib
import json
from pathlib import Path

from PIL import Image

repo = Path(__file__).resolve().parents[2]
root = repo / "release" / "evidence" / "e16"
captures = [
    ("constitution", "pt-BR", root / "constitution-pt-BR.png"),
    ("charter", "en-US", root / "charter-en-US.png"),
    ("bad-missing-owner", "pt-BR", root / "bad-missing-owner-pt-BR.png"),
]
records = []
for workspace, locale, path in captures:
    data = path.read_bytes()
    with Image.open(path) as image:
        rgb = image.convert("RGB").resize((144, 90))
        pixels = list(rgb.get_flattened_data())
        unique = len(set(pixels))
        visible = sum(1 for red, green, blue in pixels if max(red, green, blue) > 55)
        records.append(
            {
                "workspace": workspace,
                "locale": locale,
                "path": str(path.relative_to(repo)).replace("\\", "/"),
                "sha256": hashlib.sha256(data).hexdigest(),
                "format": image.format,
                "width": image.width,
                "height": image.height,
                "sampleUniqueColors": unique,
                "visibleContentRatio": round(visible / len(pixels), 4),
                "nonBlank": unique >= 20 and visible / len(pixels) >= 0.03,
            }
        )

geometry = {(item["width"], item["height"]) for item in records}
distinct = len({item["sha256"] for item in records}) == len(records)
green = all(item["nonBlank"] and item["width"] == 1440 and item["height"] == 900 for item in records)
report = {
    "schemaVersion": "aipc.e16.render-regression.v1",
    "status": "green" if green and distinct else "failed",
    "captures": records,
    "sameGeometry": len(geometry) == 1,
    "capturesDistinct": distinct,
    "inspection": "Native typed Constitution and Charter workspaces plus a missing-owner rejection; no generic JSON form and no WebView.",
}
(root / "render-regression.json").write_text(
    json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
print(json.dumps({"status": report["status"], "captures": len(records), "geometry": sorted(geometry)}))
