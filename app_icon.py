"""Programmatic icon generator for Windows Taskbar (.ico) and System Tray (PIL.Image)."""

from __future__ import annotations

import os
from PIL import Image, ImageDraw


def create_app_image(size: int = 64, state: str = "active") -> Image.Image:
    """Create a crisp high-DPI icon representing network speed control.

    state:
        - "active": emerald/cyan accent (rules actively throttling)
        - "idle": royal blue accent (monitoring / ready)
        - "paused": amber/orange accent (limits paused)
        - "unprivileged": slate/amber accent (monitoring only, non-admin)
    """
    scale = 4
    canvas_size = size * scale
    img = Image.new("RGBA", (canvas_size, canvas_size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    pad = int(canvas_size * 0.06)
    radius = int(canvas_size * 0.24)

    # Background rounded square
    bg_color = (18, 24, 38, 255)
    border_map = {
        "active": (16, 185, 129, 255),       # Emerald green
        "idle": (59, 130, 246, 255),         # Blue
        "paused": (245, 158, 11, 255),       # Amber
        "unprivileged": (148, 163, 184, 255), # Slate
    }
    accent = border_map.get(state, border_map["idle"])

    draw.rounded_rectangle(
        [pad, pad, canvas_size - pad, canvas_size - pad],
        radius=radius,
        fill=bg_color,
        outline=accent,
        width=max(4, int(canvas_size * 0.055)),
    )

    # Speedometer arc (upper half)
    arc_margin = int(canvas_size * 0.20)
    arc_box = [arc_margin, arc_margin, canvas_size - arc_margin, canvas_size - arc_margin]
    arc_width = max(6, int(canvas_size * 0.085))
    draw.arc(arc_box, start=195, end=345, fill=(51, 65, 85, 255), width=arc_width)
    draw.arc(arc_box, start=195, end=295, fill=accent, width=arc_width)

    # Down arrow (Download - Cyan) on bottom-left & Up arrow (Upload - Violet/Amber) on bottom-right
    cx = canvas_size // 2
    arrow_w = int(canvas_size * 0.11)
    shaft_w = max(4, int(canvas_size * 0.055))

    # Left Down Arrow (Download)
    lx = cx - int(canvas_size * 0.15)
    top_y = int(canvas_size * 0.44)
    bot_y = int(canvas_size * 0.77)
    head_h = int(canvas_size * 0.13)
    dl_color = (56, 189, 248, 255) if state != "paused" else (148, 163, 184, 255)
    draw.rectangle([lx - shaft_w // 2, top_y, lx + shaft_w // 2, bot_y - head_h + 2], fill=dl_color)
    draw.polygon([(lx - arrow_w, bot_y - head_h), (lx + arrow_w, bot_y - head_h), (lx, bot_y)], fill=dl_color)

    # Right Up Arrow (Upload)
    rx = cx + int(canvas_size * 0.15)
    ul_color = (167, 139, 250, 255) if state != "paused" else (148, 163, 184, 255)
    draw.rectangle([rx - shaft_w // 2, top_y + head_h - 2, rx + shaft_w // 2, bot_y], fill=ul_color)
    draw.polygon([(rx - arrow_w, top_y + head_h), (rx + arrow_w, top_y + head_h), (rx, top_y)], fill=ul_color)

    # Status indicator dot in bottom-right corner
    dot_r = int(canvas_size * 0.11)
    dot_cx = canvas_size - pad - dot_r + int(canvas_size * 0.02)
    dot_cy = canvas_size - pad - dot_r + int(canvas_size * 0.02)
    draw.ellipse(
        [dot_cx - dot_r, dot_cy - dot_r, dot_cx + dot_r, dot_cy + dot_r],
        fill=accent,
        outline=(15, 23, 42, 255),
        width=max(3, int(canvas_size * 0.03)),
    )

    return img.resize((size, size), Image.Resampling.LANCZOS)


def ensure_ico_file(target_path: str, state: str = "active") -> str:
    """Generate a multi-resolution .ico file for Windows Taskbar and PyInstaller."""
    os.makedirs(os.path.dirname(os.path.abspath(target_path)), exist_ok=True)
    base = create_app_image(256, state=state)
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base.save(target_path, format="ICO", sizes=sizes)
    return target_path
