"""
NetPulse CLI entry-point.

Usage:
    netpulse [OPTIONS] <logfile> [<logfile> ...]

Options:
    -f, --format    Output format: text|json|html  (default: text)
    -o, --output    Write output to a file instead of stdout
    -w, --window    Correlation window in seconds   (default: 120)
    -m, --min-events Minimum events to form an incident (default: 2)
    -H, --host      Override default hostname for unlabelled logs
    -s, --severity  Minimum severity to display: INFO|LOW|MEDIUM|HIGH|CRITICAL
    -v, --verbose   Verbose logging
    --version       Show version and exit
"""

import argparse
import logging
import sys
import os
from typing import List

from . import __version__
from .parsers import parse_log_file
from .correlator import EventCorrelator
from .reporter import render_text, render_json, render_html
from .models import EventSeverity, IncidentWindow

_SEV_ORDER = [s.value for s in [
    EventSeverity.INFO, EventSeverity.LOW,
    EventSeverity.MEDIUM, EventSeverity.HIGH, EventSeverity.CRITICAL
]]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netpulse",
        description="NetPulse — Network Event Correlator & Incident Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("logfiles", nargs="+", metavar="LOGFILE",
                   help="Router/switch log files to analyse")
    p.add_argument("-f", "--format", choices=["text", "json", "html"],
                   default="text", help="Output format (default: text)")
    p.add_argument("-o", "--output", metavar="FILE",
                   help="Write report to FILE instead of stdout")
    p.add_argument("-w", "--window", type=int, default=120,
                   help="Correlation window in seconds (default: 120)")
    p.add_argument("-m", "--min-events", type=int, default=2,
                   help="Minimum events to form an incident (default: 2)")
    p.add_argument("-H", "--host", default="unknown",
                   help="Default hostname for logs without one")
    p.add_argument("-s", "--severity",
                   choices=_SEV_ORDER, default="LOW",
                   help="Minimum severity to include in report (default: LOW)")
    p.add_argument("-v", "--verbose", action="store_true",
                   help="Enable verbose (DEBUG) logging")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def filter_incidents(incidents: List[IncidentWindow], min_severity: str) -> List[IncidentWindow]:
    min_idx = _SEV_ORDER.index(min_severity)
    return [i for i in incidents if _SEV_ORDER.index(i.severity.value) >= min_idx]


def main(argv: List[str] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )

    # Collect all events from all files
    all_events = []
    for path in args.logfiles:
        if not os.path.isfile(path):
            print(f"ERROR: File not found: {path}", file=sys.stderr)
            return 1
        events = parse_log_file(path, default_host=args.host)
        all_events.extend(events)

    if not all_events:
        print("No events parsed. Check your log files and try --verbose.", file=sys.stderr)
        return 0

    correlator = EventCorrelator(
        window_seconds=args.window,
        min_events=args.min_events,
    )
    incidents = correlator.correlate(all_events)
    incidents = filter_incidents(incidents, args.severity)

    # Render
    use_colour = sys.stdout.isatty() and args.format == "text"
    if args.format == "text":
        report = render_text(incidents, use_colour=use_colour)
    elif args.format == "json":
        report = render_json(incidents)
    else:
        report = render_html(incidents)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(report)
        print(f"Report written to {args.output}")
    else:
        print(report)

    return 0


if __name__ == "__main__":
    sys.exit(main())
