"""
Top-level page layout: header / upload bar, sidebar (grouped module list),
and the main content panel where results render.
"""
from __future__ import annotations

from dash import dcc, html

from registry import modules_by_category

CATEGORY_ICONS = {
    "Overview": "bi-speedometer2",
    "Core Network & Transport": "bi-diagram-3",
    "Hosts & Name Discovery": "bi-hdd-network",
    "Web & Application Protocols": "bi-globe2",
    "Remote Access & Admin": "bi-terminal",
    "Files, Streams & Carving": "bi-folder2-open",
    "Security & Threat Hunting": "bi-shield-exclamation",
    "Timeline & Forensics": "bi-clock-history",
    "Industrial / OT & ICS Protocols": "bi-cpu",
}


def _module_button(mod) -> html.Button:
    return html.Button(
        mod.label,
        id={"type": "module-btn", "step": mod.step},
        n_clicks=0,
        className="module-btn",
    )


def _category_block(category: str, mods: list, open_default: bool = False) -> html.Details:
    icon = CATEGORY_ICONS.get(category, "bi-folder")
    return html.Details(
        open=open_default,
        className="category-block",
        children=[
            html.Summary(
                [
                    html.I(className=f"bi {icon} category-icon"),
                    html.Span(category),
                    html.Span(str(len(mods)), className="category-count"),
                ],
                className="category-summary",
            ),
            html.Div(
                [_module_button(m) for m in mods],
                className="category-modules",
            ),
        ],
    )


def build_sidebar() -> html.Div:
    grouped = modules_by_category()
    blocks = []
    for category, mods in grouped.items():
        if category == "Overview":
            continue  # Overview is pinned above the accordion, not inside it
        blocks.append(_category_block(category, mods))
    return html.Div(
        id="sidebar",
        className="sidebar",
        children=[
            html.Div(
                className="sidebar-pinned",
                children=[
                    html.Button(
                        [html.I(className="bi bi-speedometer2"), html.Span("Overview")],
                        id={"type": "module-btn", "step": "overview"},
                        n_clicks=0,
                        className="module-btn pinned-btn active",
                    ),
                ],
            ),
            html.Div(className="sidebar-divider"),
            html.Div(blocks, className="sidebar-scroll"),
        ],
    )


def build_header() -> html.Div:
    return html.Div(
        className="topbar",
        children=[
            html.Div(
                className="brand",
                children=[
                    html.I(className="bi bi-hdd-network-fill brand-icon"),
                    html.Div(
                        [
                            html.Div("PCAPPER", className="brand-title"),
                            html.Div(
                                "Network & OT Capture Analysis Console",
                                className="brand-subtitle",
                            ),
                        ]
                    ),
                ],
            ),
            html.Div(
                className="upload-area",
                children=[
                    dcc.Upload(
                        id="pcap-upload",
                        children=html.Div(
                            [
                                html.I(className="bi bi-cloud-arrow-up"),
                                html.Span(" Drop a .pcap / .pcapng file here, or click to browse"),
                            ],
                            id="upload-label",
                        ),
                        multiple=False,
                        className="upload-box",
                    ),
                    html.Div(id="upload-status", className="upload-status"),
                ],
            ),
        ],
    )


def build_layout() -> html.Div:
    return html.Div(
        className="app-shell",
        children=[
            build_header(),
            html.Div(
                className="body-row",
                children=[
                    build_sidebar(),
                    html.Div(
                        id="content-panel",
                        className="content-panel",
                        children=[
                            html.Div(
                                "Upload a capture file to begin.",
                                className="empty-state",
                            )
                        ],
                    ),
                ],
            ),
            # ---- client-side state ----
            dcc.Store(id="session-store", storage_type="session"),
            dcc.Store(id="active-module-store", storage_type="memory", data="overview"),
            dcc.Store(id="extra-input-store", storage_type="memory", data={}),
        ],
    )
