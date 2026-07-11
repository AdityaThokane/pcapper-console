"""
PCAPPER Console - entry point.

Run with:
    python app.py

Then open http://127.0.0.1:8050 in your browser.
"""
from __future__ import annotations

import dash

from callbacks import register_callbacks
from layout import build_layout

EXTERNAL_STYLESHEETS = [
    # Bootstrap Icons (cosmetic only - used for the small <i class="bi ..."> icons)
    "https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css",
]

app = dash.Dash(
    __name__,
    title="PCAPPER Console",
    external_stylesheets=EXTERNAL_STYLESHEETS,
    suppress_callback_exceptions=True,
)

app.layout = build_layout()
register_callbacks(app)

if __name__ == "__main__":
    # dev_tools_hot_reload=False works around a Dash bug on Python 3.14+
    # (pkgutil.find_loader was removed in 3.14; older Dash releases still
    # call it inside the hot-reload setup). Upgrading Dash (`pip install
    # -U dash`, 3.4+) fixes it properly and you can drop this flag.
    app.run(debug=True, dev_tools_hot_reload=False, host="127.0.0.1", port=8050)
