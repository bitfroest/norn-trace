#!/usr/bin/env python3
"""Generate the app icons (crates/norn-app/icons/icon.png, icon.ico) from the master.

Master: docs/icon.svg (source), rendered as docs/icon-1024.png. Three threads
(the norns) join into a timeline with two events (the «trace»).
Needs Pillow: python3 tools/make_icon.py
"""
import os
from PIL import Image

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
src = Image.open(os.path.join(root, "docs", "icon-1024.png")).convert("RGBA")
out = os.path.join(root, "crates", "norn-app", "icons")
icon = src.resize((256, 256), Image.LANCZOS)
icon.save(os.path.join(out, "icon.png"))
icon.save(os.path.join(out, "icon.ico"),
          sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print("icons written to", out)
