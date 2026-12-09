from __future__ import annotations

import hashlib
import json
from pathlib import Path

from PIL import Image, ImageDraw


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "design" / "brand" / "generated"


def draw_icon(size: int) -> Image.Image:
    scale = size / 256
    image = Image.new("RGBA", (size, size), "#070B10")
    draw = ImageDraw.Draw(image)

    def line(points: list[tuple[int, int]], fill: str, width: int) -> None:
        draw.line([(round(x * scale), round(y * scale)) for x, y in points], fill=fill, width=max(1, round(width * scale)), joint="curve")

    line([(72, 48), (48, 48), (48, 208), (72, 208)], "#35D0C5", 14)
    line([(184, 48), (208, 48), (208, 208), (184, 208)], "#35D0C5", 14)
    line([(104, 48), (88, 48), (88, 208), (104, 208)], "#4B9FFF", 12)
    line([(152, 48), (168, 48), (168, 208), (152, 208)], "#4B9FFF", 12)
    line([(128, 56), (128, 200)], "#8D7CFF", 8)
    for center_y in (76, 112, 148, 184):
        outer = [round((128 - 14) * scale), round((center_y - 14) * scale), round((128 + 14) * scale), round((center_y + 14) * scale)]
        inner = [round((128 - 10) * scale), round((center_y - 10) * scale), round((128 + 10) * scale), round((center_y + 10) * scale)]
        draw.ellipse(outer, fill="#070B10")
        draw.ellipse(inner, fill="#D5DEE4")
    return image


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    image = draw_icon(1024)
    png = OUT / "aipc-app-icon-1024.png"
    image.save(png, format="PNG", optimize=True)
    icon = OUT / "aipc-app-icon.ico"
    image.save(icon, format="ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    manifest = {
        "schemaVersion": "aipc.brand-assets.v1",
        "sourceGeometry": "design/brand/covenant-lattice-mark.svg",
        "assets": [
            {"path": str(png.relative_to(ROOT)).replace("\\", "/"), "sha256": sha256(png), "purpose": "high-resolution app icon"},
            {"path": str(icon.relative_to(ROOT)).replace("\\", "/"), "sha256": sha256(icon), "purpose": "Windows multi-size app icon"},
        ],
    }
    path = OUT / "brand-manifest.json"
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()

