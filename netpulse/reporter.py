"""
Output formatters: plain text, JSON, and HTML incident reports.
"""

import json
import textwrap
from datetime import datetime
from typing import List

from .models import IncidentWindow, EventSeverity

# ANSI colour codes (stripped when output is not a TTY)
_COLOURS = {
    EventSeverity.CRITICAL: "\033[91m",  # bright red
    EventSeverity.HIGH:     "\033[31m",  # red
    EventSeverity.MEDIUM:   "\033[33m",  # yellow
    EventSeverity.LOW:      "\033[36m",  # cyan
    EventSeverity.INFO:     "\033[32m",  # green
    "reset":                "\033[0m",
    "bold":                 "\033[1m",
}


def _colour(text: str, sev: EventSeverity, use_colour: bool = True) -> str:
    if not use_colour:
        return text
    return f"{_COLOURS[sev]}{text}{_COLOURS['reset']}"


def _bold(text: str, use_colour: bool = True) -> str:
    if not use_colour:
        return text
    return f"{_COLOURS['bold']}{text}{_COLOURS['reset']}"


# ---------------------------------------------------------------------------
# Plain-text report
# ---------------------------------------------------------------------------

def render_text(incidents: List[IncidentWindow], use_colour: bool = True) -> str:
    if not incidents:
        return "✅  No incidents detected."

    lines = [_bold("=" * 72, use_colour),
             _bold("  NetPulse Incident Report", use_colour),
             _bold(f"  Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", use_colour),
             _bold("=" * 72, use_colour), ""]

    for inc in incidents:
        sev_tag = _colour(f"[{inc.severity.value}]", inc.severity, use_colour)
        lines.append(f"{sev_tag}  {_bold(inc.incident_id, use_colour)}  {inc.title}")
        lines.append(f"  Time  : {inc.start_time.strftime('%H:%M:%S')} → "
                     f"{inc.end_time.strftime('%H:%M:%S')}  "
                     f"({inc.duration_seconds:.0f}s)")
        lines.append(f"  Hosts : {', '.join(inc.affected_hosts) or '—'}")
        if inc.affected_interfaces:
            lines.append(f"  IFaces: {', '.join(inc.affected_interfaces)}")
        if inc.affected_prefixes:
            pfx = inc.affected_prefixes[:5]
            more = len(inc.affected_prefixes) - 5
            pfx_str = ", ".join(pfx) + (f" … +{more} more" if more > 0 else "")
            lines.append(f"  Pfxs  : {pfx_str}")
        lines.append(f"  Events: {len(inc.events)}")
        lines.append("")
        hint_lines = textwrap.wrap(f"  💡 {inc.root_cause_hint}", width=70)
        lines.extend(hint_lines)
        lines.append("")

        # Event timeline
        lines.append("  Event Timeline:")
        for ev in inc.events:
            tag = _colour(f"[{ev.severity.value:8}]", ev.severity, use_colour)
            lines.append(f"    {ev.timestamp.strftime('%H:%M:%S')}  {tag}  "
                         f"{ev.event_type.value}  {ev.source_host}")
        lines.append("")
        lines.append("  " + "-" * 68)
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

def render_json(incidents: List[IncidentWindow], indent: int = 2) -> str:
    data = {
        "generated_at": datetime.utcnow().isoformat(),
        "total_incidents": len(incidents),
        "incidents": [inc.to_dict() for inc in incidents],
    }
    return json.dumps(data, indent=indent, default=str)


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

_SEV_COLOURS_HTML = {
    EventSeverity.CRITICAL: "#d62728",
    EventSeverity.HIGH:     "#e05c2e",
    EventSeverity.MEDIUM:   "#e09e2e",
    EventSeverity.LOW:      "#4878d0",
    EventSeverity.INFO:     "#2ca02c",
}

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <title>NetPulse Report</title>
  <style>
    body {{ font-family: 'Segoe UI', sans-serif; background:#1e1e2e; color:#cdd6f4; margin:0; padding:20px; }}
    h1   {{ color:#89dceb; }}
    .meta {{ color:#a6adc8; font-size:0.9em; }}
    .incident {{ background:#313244; border-left:4px solid {border}; border-radius:6px;
                 padding:16px 20px; margin:20px 0; }}
    .inc-header {{ display:flex; align-items:center; gap:12px; }}
    .badge {{ padding:3px 10px; border-radius:4px; font-weight:bold;
              font-size:0.85em; color:#fff; background:{badge_bg}; }}
    .inc-id  {{ color:#cba6f7; font-family:monospace; }}
    .inc-title {{ font-size:1.1em; font-weight:600; }}
    .meta-row {{ margin:8px 0 0; font-size:0.88em; color:#a6adc8; }}
    .hint    {{ background:#45475a; border-radius:4px; padding:10px 14px;
                margin:12px 0; font-style:italic; color:#f9e2af; }}
    table    {{ width:100%; border-collapse:collapse; margin-top:10px; font-size:0.85em; }}
    th       {{ background:#1e1e2e; text-align:left; padding:6px 10px; color:#89b4fa; }}
    td       {{ padding:5px 10px; border-bottom:1px solid #45475a; }}
    .sev     {{ font-weight:bold; }}
  </style>
</head>
<body>
<h1>🔍 NetPulse Incident Report</h1>
<p class="meta">Generated: {generated} &nbsp;|&nbsp; Total incidents: {total}</p>
{body}
</body>
</html>
"""

_INCIDENT_BLOCK = """\
<div class="incident" style="border-left-color:{border}">
  <div class="inc-header">
    <span class="badge" style="background:{badge_bg}">{severity}</span>
    <span class="inc-id">{incident_id}</span>
    <span class="inc-title">{title}</span>
  </div>
  <div class="meta-row">
    🕐 {start} → {end} ({duration}s) &nbsp;|&nbsp;
    🖥 {hosts}
    {ifaces_row}
    {prefixes_row}
  </div>
  <div class="hint">💡 {hint}</div>
  <table>
    <tr><th>Time</th><th>Severity</th><th>Type</th><th>Host</th><th>Message</th></tr>
    {event_rows}
  </table>
</div>
"""

_EVENT_ROW = (
    '<tr><td>{ts}</td>'
    '<td class="sev" style="color:{colour}">{sev}</td>'
    '<td>{etype}</td><td>{host}</td>'
    '<td style="font-family:monospace;font-size:0.8em;max-width:500px;overflow:hidden">{msg}</td></tr>'
)


def render_html(incidents: List[IncidentWindow]) -> str:
    if not incidents:
        body = "<p>✅ No incidents detected.</p>"
    else:
        blocks = []
        for inc in incidents:
            colour = _SEV_COLOURS_HTML.get(inc.severity, "#888")
            event_rows = "\n    ".join(
                _EVENT_ROW.format(
                    ts=e.timestamp.strftime("%H:%M:%S"),
                    colour=_SEV_COLOURS_HTML.get(e.severity, "#ccc"),
                    sev=e.severity.value,
                    etype=e.event_type.value,
                    host=e.source_host,
                    msg=e.raw_message[:120].replace("<", "&lt;"),
                )
                for e in inc.events
            )
            ifaces_row = ""
            if inc.affected_interfaces:
                ifaces_row = f"&nbsp;|&nbsp; 🔌 {', '.join(inc.affected_interfaces)}"
            prefixes_row = ""
            if inc.affected_prefixes:
                pfx = inc.affected_prefixes[:5]
                prefixes_row = f"&nbsp;|&nbsp; 🌐 {', '.join(pfx)}"

            blocks.append(_INCIDENT_BLOCK.format(
                border=colour,
                badge_bg=colour,
                severity=inc.severity.value,
                incident_id=inc.incident_id,
                title=inc.title,
                start=inc.start_time.strftime("%H:%M:%S"),
                end=inc.end_time.strftime("%H:%M:%S"),
                duration=f"{inc.duration_seconds:.0f}",
                hosts=", ".join(inc.affected_hosts),
                ifaces_row=ifaces_row,
                prefixes_row=prefixes_row,
                hint=inc.root_cause_hint,
                event_rows=event_rows,
            ))
        body = "\n".join(blocks)

    return _HTML_TEMPLATE.format(
        generated=datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        total=len(incidents),
        body=body,
        border="#89b4fa",
        badge_bg="#89b4fa",
    )
