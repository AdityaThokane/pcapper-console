"""
All Dash callbacks for the pcapper console.

Architecture (4 callbacks, each with one clear job):

  1. handle_upload        -> save the uploaded capture, seed session-store
  2. select_module         -> clicking a sidebar button sets active-module-store
  3. handle_extra_submit   -> "Run" button on a special-input form (search,
                               host IP, optional filters) writes into
                               extra-input-store
  4. handle_ioc_upload     -> the IOC-file special form has its own tiny
                               upload-driven callback
  5. render_content        -> the single source of truth for what's painted
                               into #content-panel; reacts to active module,
                               the current capture, and any extra input
"""
from __future__ import annotations

from pathlib import Path

import dash
from dash import ALL, Input, Output, State, callback_context, dcc, html

from ansi_render import build_error_html_document, build_report_html_document
from overview_view import build_overview_layout
from registry import MODULES_BY_STEP
from utils import human_size, preload_packets, release_preloaded, run_module, save_upload

from pcapper.analyzer import analyze_pcap


# --------------------------------------------------------------------------- #
# 1. Upload
# --------------------------------------------------------------------------- #
def register_callbacks(app: dash.Dash) -> None:

    @app.callback(
        Output("session-store", "data"),
        Output("upload-status", "children"),
        Output("active-module-store", "data", allow_duplicate=True),
        Output("extra-input-store", "data", allow_duplicate=True),
        Input("pcap-upload", "contents"),
        State("pcap-upload", "filename"),
        State("session-store", "data"),
        prevent_initial_call=True,
    )
    def handle_upload(contents, filename, prev_session):
        if not contents:
            return dash.no_update, dash.no_update, dash.no_update, dash.no_update

        try:
            path, size_bytes = save_upload(filename, contents)
        except Exception as exc:  # noqa: BLE001
            return (
                dash.no_update,
                html.Div(f"Upload failed: {exc}", className="upload-error"),
                dash.no_update,
                dash.no_update,
            )

        # Release the previous capture's preloaded packets (if any) before
        # parsing the new one, so we don't hold every file ever uploaded in
        # this server process's memory for the life of the session.
        if prev_session and prev_session.get("path"):
            release_preloaded(prev_session["path"])

        # Parse the capture with Scapy exactly once here, and register that
        # packet list as the "forced view" for this path (see utils.py's
        # docstring). Every analyze_*() call for the rest of this file's
        # lifetime - DNS, HTTP, FTP, the ~28 Overview sub-analyzers, all of
        # it - will transparently reuse these same parsed packets instead of
        # each re-reading and re-dissecting the file from disk on its own.
        # If the file is too large to preload (see PRELOAD_MAX_MB) this
        # returns (None, None) and every module just falls back to reading
        # from disk as before - slower, but still correct.
        packets, meta = preload_packets(path, show_status=False)

        try:
            base = analyze_pcap(path, show_status=False, packets=packets, meta=meta)
            packet_count = base.packet_count
            duration = base.duration_seconds or 0
        except Exception as exc:  # noqa: BLE001
            release_preloaded(path)
            return (
                dash.no_update,
                html.Div(
                    f"'{filename}' was saved but could not be parsed: {exc}",
                    className="upload-error",
                ),
                dash.no_update,
                dash.no_update,
            )

        session_data = {
            "path": str(path),
            "filename": filename,
            "size_bytes": size_bytes,
            "packet_count": packet_count,
            "duration_seconds": duration,
        }
        status = html.Div(
            [
                html.I(className="bi bi-check-circle-fill status-ok-icon"),
                html.Span(
                    f" {filename}  ·  {human_size(size_bytes)}  ·  "
                    f"{packet_count:,} packets  ·  {duration:.1f}s"
                ),
            ],
            className="upload-success",
        )
        # New capture -> always reset to the Overview tab with clean inputs
        return session_data, status, "overview", {}

    # ----------------------------------------------------------------------- #
    # 2. Sidebar module selection
    # ----------------------------------------------------------------------- #
    @app.callback(
        Output("active-module-store", "data"),
        Input({"type": "module-btn", "step": ALL}, "n_clicks"),
        prevent_initial_call=True,
    )
    def select_module(_n_clicks):
        triggered = callback_context.triggered_id
        if not triggered or not isinstance(triggered, dict):
            return dash.no_update
        return triggered.get("step", "overview")

    # ----------------------------------------------------------------------- #
    # 2b. Sidebar active-button highlighting
    # ----------------------------------------------------------------------- #
    @app.callback(
        Output({"type": "module-btn", "step": ALL}, "className"),
        Input("active-module-store", "data"),
        State({"type": "module-btn", "step": ALL}, "id"),
    )
    def highlight_active(active_step, ids):
        classes = []
        for comp_id in ids:
            is_pinned = comp_id["step"] == "overview"
            base = "module-btn pinned-btn" if is_pinned else "module-btn"
            if comp_id["step"] == active_step:
                base += " active"
            classes.append(base)
        return classes

    # ----------------------------------------------------------------------- #
    # 3. Special text-input forms (search / host IP / optional filters)
    # ----------------------------------------------------------------------- #
    @app.callback(
        Output("extra-input-store", "data", allow_duplicate=True),
        Input({"type": "extra-submit-btn", "step": ALL}, "n_clicks"),
        State({"type": "extra-input-field", "step": ALL}, "value"),
        State("extra-input-store", "data"),
        prevent_initial_call=True,
    )
    def handle_extra_submit(_n_clicks, values, current):
        # Exactly one special-input form (and therefore one matching
        # extra-input-field) is ever rendered at a time, since
        # render_content only shows the form for the currently active
        # module. So the triggered button's step is enough to know which
        # value belongs to it - no id correlation needed.
        triggered = callback_context.triggered_id
        if not triggered or not isinstance(triggered, dict):
            return dash.no_update
        step = triggered.get("step")
        value = values[0] if values else ""
        current = dict(current or {})
        current[step] = {"kind": "text", "value": value or ""}
        return current

    # ----------------------------------------------------------------------- #
    # 3b. The IOC special form's file upload (auto-runs once a file lands)
    # ----------------------------------------------------------------------- #
    @app.callback(
        Output("extra-input-store", "data", allow_duplicate=True),
        Input({"type": "extra-upload", "step": ALL}, "contents"),
        State({"type": "extra-upload", "step": ALL}, "filename"),
        State("extra-input-store", "data"),
        prevent_initial_call=True,
    )
    def handle_ioc_upload(contents_list, filenames, current):
        triggered = callback_context.triggered_id
        if not triggered or not isinstance(triggered, dict):
            return dash.no_update
        step = triggered.get("step")
        contents = contents_list[0] if contents_list else None
        filename = filenames[0] if filenames else None
        if not contents:
            return dash.no_update
        try:
            saved_path, _size = save_upload(filename or "ioc_list.txt", contents)
        except Exception as exc:  # noqa: BLE001
            current = dict(current or {})
            current[step] = {"kind": "error", "value": str(exc)}
            return current
        current = dict(current or {})
        current[step] = {"kind": "file", "value": str(saved_path), "filename": filename}
        return current

    # ----------------------------------------------------------------------- #
    # 4. Main render: decides what goes in #content-panel
    # ----------------------------------------------------------------------- #
    @app.callback(
        Output("content-panel", "children"),
        Input("active-module-store", "data"),
        Input("session-store", "data"),
        Input("extra-input-store", "data"),
    )
    def render_content(active_step, session_data, extra_data):
        step = active_step or "overview"
        mod = MODULES_BY_STEP.get(step)
        extra_data = extra_data or {}

        if mod is None:
            return html.Div("Unknown module.", className="empty-state")

        has_file = bool(session_data and session_data.get("path"))

        if not has_file:
            return html.Div(
                [
                    html.I(className="bi bi-cloud-arrow-up empty-icon"),
                    html.Div("Upload a capture file to begin.", className="empty-state-title"),
                    html.Div(
                        f"Selected module: {mod.label}",
                        className="empty-state-sub",
                    ),
                ],
                className="empty-state",
            )

        path = Path(session_data["path"])

        # ---- Overview gets the custom dashboard, everything else is generic ----
        if step == "overview":
            try:
                return build_overview_layout(path)
            except Exception as exc:  # noqa: BLE001
                return _error_panel(str(exc))

        entry = extra_data.get(step)

        # ---- modules that need input before they can run ----
        if mod.input_kind == "required_text":
            if not entry or not entry.get("value"):
                return _text_input_form(mod)
            return _run_and_render(mod, path, args=(entry["value"],))

        if mod.input_kind == "required_host":
            if not entry or not entry.get("value"):
                return _host_input_form(mod, path)
            return _run_and_render(mod, path, args=(entry["value"],))

        if mod.input_kind == "required_file":
            if not entry or entry.get("kind") != "file":
                form = _file_input_form(mod)
                if entry and entry.get("kind") == "error":
                    form.children.insert(0, _inline_error(entry["value"]))
                return form
            return _run_and_render(mod, path, args=(Path(entry["value"]),))

        if mod.input_kind == "optional_text":
            value = (entry or {}).get("value", "")
            filter_bar = _optional_filter_bar(mod, value)
            result_panel = _run_and_render(mod, path, args=(value or None,))
            return html.Div([filter_bar, result_panel])

        # ---- plain modules: just run them ----
        return _run_and_render(mod, path)


# ------------------------------------------------------------------------- #
# Rendering helpers (kept outside register_callbacks for readability)
# ------------------------------------------------------------------------- #
def _run_and_render(mod, path: Path, args: tuple = ()) -> html.Div:
    result = run_module(mod.analyze_fn, mod.render_fn, path, args=args)
    if result["ok"]:
        doc = build_report_html_document(result["text"])
    else:
        doc = build_error_html_document(result["error"])
    return html.Div(
        className="report-frame-wrap",
        children=[
            html.Iframe(
                srcDoc=doc,
                sandbox="",
                className="report-frame",
            )
        ],
    )


def _error_panel(message: str) -> html.Div:
    return html.Div(
        className="report-frame-wrap",
        children=[
            html.Iframe(
                srcDoc=build_error_html_document(message),
                sandbox="",
                className="report-frame",
            )
        ],
    )


def _inline_error(message: str) -> html.Div:
    return html.Div(message, className="form-error")


def _form_shell(mod, title: str, body) -> html.Div:
    return html.Div(
        className="input-form",
        children=[
            html.Div(mod.label, className="input-form-title"),
            html.Div(title, className="input-form-sub"),
            body,
        ],
    )


def _text_input_form(mod) -> html.Div:
    body = html.Div(
        className="input-form-row",
        children=[
            dcc.Input(
                id={"type": "extra-input-field", "step": mod.step},
                type="text",
                placeholder=mod.placeholder,
                debounce=True,
                className="text-field",
            ),
            html.Button(
                "Run",
                id={"type": "extra-submit-btn", "step": mod.step},
                n_clicks=0,
                className="run-btn",
            ),
        ],
    )
    return _form_shell(mod, "This module needs one more piece of input before it can run:", body)


def _host_input_form(mod, path: Path) -> html.Div:
    hint = html.Div(
        [
            "Tip: not sure which IP to use? Check the ",
            html.B("IP Address Inventory"),
            " or ",
            html.B("Host Inventory"),
            " tabs first to see every host this capture saw.",
        ],
        className="form-hint",
    )
    body = html.Div(
        [
            html.Div(
                className="input-form-row",
                children=[
                    dcc.Input(
                        id={"type": "extra-input-field", "step": mod.step},
                        type="text",
                        placeholder=mod.placeholder,
                        debounce=True,
                        className="text-field",
                    ),
                    html.Button(
                        "Run",
                        id={"type": "extra-submit-btn", "step": mod.step},
                        n_clicks=0,
                        className="run-btn",
                    ),
                ],
            ),
            hint,
        ]
    )
    return _form_shell(
        mod, "This module is host-centric - enter a target IP address to inspect:", body
    )


def _file_input_form(mod) -> html.Div:
    body = dcc.Upload(
        id={"type": "extra-upload", "step": mod.step},
        children=html.Div(
            [
                html.I(className="bi bi-file-earmark-arrow-up"),
                html.Span(f" {mod.placeholder}"),
            ]
        ),
        className="upload-box small",
        multiple=False,
    )
    return _form_shell(mod, "This module needs a supporting file:", body)


def _optional_filter_bar(mod, current_value: str) -> html.Div:
    return html.Div(
        className="input-form-row optional-filter-row",
        children=[
            dcc.Input(
                id={"type": "extra-input-field", "step": mod.step},
                type="text",
                placeholder=mod.placeholder,
                value=current_value or "",
                debounce=True,
                className="text-field",
            ),
            html.Button(
                "Apply Filter",
                id={"type": "extra-submit-btn", "step": mod.step},
                n_clicks=0,
                className="run-btn secondary",
            ),
        ],
    )
