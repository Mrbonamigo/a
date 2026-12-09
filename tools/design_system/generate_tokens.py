from __future__ import annotations

import hashlib
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "design" / "tokens" / "covenant-lattice.tokens.json"


def source_hash() -> str:
    return hashlib.sha256(SOURCE.read_bytes()).hexdigest()


def css_name(name: str) -> str:
    out = []
    for char in name:
        if char.isupper():
            out.extend(["-", char.lower()])
        else:
            out.append(char)
    return "".join(out)


def axaml(data: dict[str, object]) -> str:
    colors = data["color"]
    typography = data["typography"]
    space = data["space"]
    radius = data["radius"]
    density = data["density"]
    motion = data["motion"]
    lines = [
        '<Styles xmlns="https://github.com/avaloniaui"',
        '        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">',
        "  <Styles.Resources>",
    ]
    for name, value in colors.items():
        key = name[0].upper() + name[1:]
        lines.append(f'    <Color x:Key="Aipc.Color.{key}">{value}</Color>')
        lines.append(
            f'    <SolidColorBrush x:Key="Aipc.Brush.{key}" Color="{{StaticResource Aipc.Color.{key}}}" />'
        )
    for group_name, group in (("Space", space), ("Density", density), ("Motion", motion)):
        for name, value in group.items():
            key = name[0].upper() + name[1:]
            lines.append(f'    <x:Double x:Key="Aipc.{group_name}.{key}">{value}</x:Double>')
    for name, value in radius.items():
        key = name[0].upper() + name[1:]
        lines.append(f'    <CornerRadius x:Key="Aipc.Radius.{key}">{value}</CornerRadius>')
    for name in ("displaySize", "titleSize", "bodySize", "captionSize"):
        key = name[0].upper() + name[1:]
        lines.append(f'    <x:Double x:Key="Aipc.Type.{key}">{typography[name]}</x:Double>')
    lines.extend(
        [
            "  </Styles.Resources>",
            '  <Style Selector="Window">',
            '    <Setter Property="FontFamily" Value="Inter" />',
            '    <Setter Property="Background" Value="{DynamicResource Aipc.Brush.Obsidian}" />',
            '    <Setter Property="Foreground" Value="{DynamicResource Aipc.Brush.Mist}" />',
            "  </Style>",
            '  <Style Selector="TextBlock.aipc-display">',
            '    <Setter Property="FontFamily" Value="Inter" />',
            '    <Setter Property="FontSize" Value="{DynamicResource Aipc.Type.DisplaySize}" />',
            '    <Setter Property="FontWeight" Value="SemiBold" />',
            '    <Setter Property="Foreground" Value="{DynamicResource Aipc.Brush.Mist}" />',
            "  </Style>",
            '  <Style Selector="TextBlock.aipc-eyebrow">',
            '    <Setter Property="FontFamily" Value="Inter" />',
            '    <Setter Property="FontSize" Value="{DynamicResource Aipc.Type.CaptionSize}" />',
            '    <Setter Property="FontWeight" Value="SemiBold" />',
            '    <Setter Property="Foreground" Value="{DynamicResource Aipc.Brush.CovenantTeal}" />',
            "  </Style>",
            '  <Style Selector="Border.aipc-panel">',
            '    <Setter Property="Background" Value="{DynamicResource Aipc.Brush.Carbon}" />',
            '    <Setter Property="BorderBrush" Value="{DynamicResource Aipc.Brush.Rule}" />',
            '    <Setter Property="BorderThickness" Value="1" />',
            '    <Setter Property="CornerRadius" Value="{DynamicResource Aipc.Radius.Panel}" />',
            "  </Style>",
            '  <Style Selector="Button.aipc-primary">',
            '    <Setter Property="Background" Value="{DynamicResource Aipc.Brush.CovenantTeal}" />',
            '    <Setter Property="Foreground" Value="{DynamicResource Aipc.Brush.Obsidian}" />',
            '    <Setter Property="CornerRadius" Value="{DynamicResource Aipc.Radius.Control}" />',
            "  </Style>",
            "</Styles>",
            "",
        ]
    )
    return "\n".join(lines)


def css(data: dict[str, object], product: str) -> str:
    lines = [
        f"/* Generated from covenant-lattice.tokens.json for {product}. Do not edit. */",
        ":root {",
    ]
    for group in ("color", "space", "radius", "density", "motion"):
        for name, value in data[group].items():
            suffix = "px" if group in {"space", "radius", "density"} else ("ms" if group == "motion" else "")
            lines.append(f"  --aipc-{group}-{css_name(name)}: {value}{suffix};")
    for name, value in data["typography"].items():
        if name.endswith("Size"):
            lines.append(f"  --aipc-type-{css_name(name)}: {value}px;")
        else:
            lines.append(f"  --aipc-type-{css_name(name)}: {value};")
    lines.extend(["}", ""])
    return "\n".join(lines)


def luminance(hex_color: str) -> float:
    values = [int(hex_color[index : index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in values]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(foreground: str, background: str) -> float:
    high, low = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def main() -> None:
    data = json.loads(SOURCE.read_text(encoding="utf-8"))
    digest = source_hash()
    outputs = {
        ROOT / "workbench" / "dotnet" / "Aipc.DesignSystem" / "Themes" / "CovenantLattice.axaml": axaml(data),
        ROOT / "observatory" / "dotnet" / "Aipc.Observatory.Shared" / "wwwroot" / "aipc.tokens.css": css(data, "Observatory"),
        ROOT / "canon" / "assets" / "aipc.tokens.css": css(data, "Canon"),
    }
    for path, content in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    color = data["color"]
    pairs = [
        ("mist-on-obsidian", color["mist"], color["obsidian"]),
        ("mist-on-carbon", color["mist"], color["carbon"]),
        ("muted-on-obsidian", color["muted"], color["obsidian"]),
        ("teal-on-obsidian", color["covenantTeal"], color["obsidian"]),
        ("verified-on-carbon", color["verified"], color["carbon"]),
        ("exception-on-carbon", color["exception"], color["carbon"]),
        ("violation-on-carbon", color["violation"], color["carbon"]),
    ]
    contrast_rows = []
    for name, foreground, background in pairs:
        ratio = round(contrast(foreground, background), 2)
        contrast_rows.append(
            {
                "id": name,
                "foreground": foreground,
                "background": background,
                "ratio": ratio,
                "wcagAaNormal": ratio >= 4.5,
                "wcagAaLarge": ratio >= 3.0,
            }
        )
    report = {
        "schemaVersion": "aipc.design-token-generation.v1",
        "source": "design/tokens/covenant-lattice.tokens.json",
        "sourceSha256": digest,
        "targets": [str(path.relative_to(ROOT)).replace("\\", "/") for path in outputs],
        "targetSha256": {
            str(path.relative_to(ROOT)).replace("\\", "/"): hashlib.sha256(content.encode("utf-8")).hexdigest()
            for path, content in outputs.items()
        },
        "contrast": contrast_rows,
        "contrastGate": all(row["wcagAaNormal"] for row in contrast_rows),
    }
    report_path = ROOT / "release" / "evidence" / "e02" / "token-generation-report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
