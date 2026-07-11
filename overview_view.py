"""
Custom "Overview" dashboard. Unlike every other module (which is rendered
generically as a colored text report - see ansi_render.py), this one is the
flagship view: KPI cards + charts + tables built directly from the
structured PcapSummary / OverviewSummary dataclasses, to show what a more
bespoke tab can look like.

Use this file as the template if you want to build a custom view for any
other module later (see the README section "Adding a custom dashboard tab").
"""
from __future__ import annotations

from pathlib import Path

import plotly.graph_objects as go
from dash import dash_table, dcc, html

from pcapper.analyzer import analyze_pcap
from pcapper.overview import analyze_overview

from utils import human_size

PRIORITY_COLORS = {
    "critical": "#ff5d5d",
    "high": "#ff8a5d",
    "medium": "#ffcc66",
    "low": "#6ea8ff",
    "info": "#8b949e",
}


def _kpi_card(label: str, value: str, accent: str = "#6ea8ff") -> html.Div:
    return html.Div(
        className="kpi-card",
        children=[
            html.Div(label, className="kpi-label"),
            html.Div(value, className="kpi-value", style={"color": accent}),
        ],
    )


def _protocol_chart(top_protocols: list[tuple[str, int]]) -> dcc.Graph:
    names = [p[0] for p in top_protocols[:12]]
    counts = [p[1] for p in top_protocols[:12]]
    fig = go.Figure(
        go.Bar(
            x=counts,
            y=names,
            orientation="h",
            marker=dict(color="#6ea8ff"),
        )
    )
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=10, r=10, t=10, b=10),
        height=320,
        yaxis=dict(autorange="reversed"),
        font=dict(size=12, color="#c9d1d9"),
    )
    return dcc.Graph(figure=fig, config={"displayModeBar": False})


def _talkers_table(observed_ips: list[dict]) -> dash_table.DataTable:
    rows = sorted(observed_ips, key=lambda r: r.get("bytes_total", 0), reverse=True)[:15]
    data = [
        {
            "IP": r.get("ip", ""),
            "Scope": r.get("scope", ""),
            "Role": r.get("role", ""),
            "Packets": r.get("packets_total", 0),
            "Bytes": human_size(r.get("bytes_total", 0) or 0),
            "Protocols": ", ".join(r.get("top_protocols", []) or []),
            "Top Peers": ", ".join(r.get("top_peers", []) or []),
        }
        for r in rows
    ]
    return dash_table.DataTable(
        data=data,
        columns=[{"name": c, "id": c} for c in (
            "IP", "Scope", "Role", "Packets", "Bytes", "Protocols", "Top Peers"
        )],
        style_table={"overflowX": "auto"},
        style_header={
            "backgroundColor": "#161b22",
            "color": "#8b949e",
            "fontWeight": "600",
            "border": "none",
            "fontSize": "12px",
            "textTransform": "uppercase",
        },
        style_cell={
            "backgroundColor": "#0d1117",
            "color": "#c9d1d9",
            "border": "none",
            "borderBottom": "1px solid #21262d",
            "fontSize": "13px",
            "padding": "8px 10px",
            "fontFamily": "inherit",
        },
        style_data_conditional=[
            {"if": {"row_index": "odd"}, "backgroundColor": "#11161d"},
        ],
        page_size=15,
    )


def _hunt_leads_table(hunt_leads: list[dict]) -> html.Div:
    if not hunt_leads:
        return html.Div(
            "No notable hunt leads were surfaced for this capture.",
            className="muted-note",
        )
    rows = sorted(hunt_leads, key=lambda r: r.get("score", 0), reverse=True)
    items = []
    for lead in rows[:20]:
        priority = str(lead.get("priority", "info")).lower()
        color = PRIORITY_COLORS.get(priority, "#8b949e")
        items.append(
            html.Div(
                className="lead-row",
                children=[
                    html.Span(
                        priority.upper(),
                        className="lead-badge",
                        style={"backgroundColor": color},
                    ),
                    html.Span(lead.get("entity", ""), className="lead-entity"),
                    html.Span(lead.get("finding", ""), className="lead-finding"),
                    html.Span(lead.get("evidence", ""), className="lead-evidence"),
                ],
            )
        )
    return html.Div(items, className="lead-list")


def build_overview_layout(path: Path) -> html.Div:
    base = analyze_pcap(path, show_status=False)
    ov = analyze_overview(path, show_status=False)

    duration = base.duration_seconds or 0
    duration_str = (
        f"{duration:.1f}s" if duration < 120 else f"{duration / 60:.1f}m"
    )

    kpis = html.Div(
        className="kpi-row",
        children=[
            _kpi_card("Packets", f"{base.packet_count:,}"),
            _kpi_card("Capture Size", human_size(base.size_bytes)),
            _kpi_card("Duration", duration_str),
            _kpi_card(
                "Unique IPs", str(ov.summary_details.get("unique_ips", 0))
            ),
            _kpi_card(
                "Unique Protocols",
                str(ov.summary_details.get("unique_protocols", 0)),
                accent="#3ddc84",
            ),
            _kpi_card(
                "Hunt Leads",
                str(ov.summary_details.get("hunt_leads", 0)),
                accent="#ffcc66" if ov.summary_details.get("hunt_leads") else "#8b949e",
            ),
            _kpi_card(
                "Cross-Zone Flows",
                str(ov.summary_details.get("cross_zone_flows", 0)),
                accent="#ff8a5d" if ov.summary_details.get("cross_zone_flows") else "#8b949e",
            ),
        ],
    )

    charts_row = html.Div(
        className="overview-grid",
        children=[
            html.Div(
                className="panel",
                children=[
                    html.Div("Protocol Distribution", className="panel-title"),
                    _protocol_chart(ov.top_protocols),
                ],
            ),
            html.Div(
                className="panel",
                children=[
                    html.Div("Hunt Leads - Focus Here First", className="panel-title"),
                    _hunt_leads_table(ov.hunt_leads),
                ],
            ),
        ],
    )

    talkers_panel = html.Div(
        className="panel",
        children=[
            html.Div("Top Talkers", className="panel-title"),
            _talkers_table(ov.observed_ips),
        ],
    )

    recs = ov.recommendations or []
    recs_panel = html.Div(
        className="panel",
        children=[
            html.Div("Suggested Next Steps", className="panel-title"),
            html.Ul(
                [html.Li(r) for r in recs] if recs else [html.Li("No specific follow-up suggested.")],
                className="recs-list",
            ),
        ],
    ) if recs else html.Div()

    errors_panel = html.Div()
    if base.path and getattr(ov, "errors", None):
        errors_panel = html.Div(
            className="panel panel-warning",
            children=[
                html.Div("Notes / Partial Errors", className="panel-title"),
                html.Ul([html.Li(e) for e in ov.errors]),
            ],
        )

    return html.Div(
        className="overview-container",
        children=[kpis, charts_row, talkers_panel, recs_panel, errors_panel],
    )
