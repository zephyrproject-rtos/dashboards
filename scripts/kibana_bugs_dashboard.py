#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
"""Create the Kibana dashboard for the data that analyze_bugs.py uploads.

The dashboard and its data views are generated here and imported through the Kibana saved objects API, so that the dashboard can be
recreated or changed from this file instead of by hand in Kibana.  Importing
again replaces the objects, which have fixed ids (``zephyr-bug-*``); edits
made to them in Kibana are lost.

Three data views are created:

- current state : the issues index without a time field.  Its panels show
                  the documents of the latest run (``latest: true``) whatever
                  the time range of the dashboard is.
- daily history : the same index with ``@timestamp`` as time field.
- run statistics: the stats index, one document per run.

Usage
-----
    # Write the saved objects to a file (import it under Stack Management)
    python3 scripts/kibana_bugs_dashboard.py --output bugs_dashboard.ndjson

    # Or import them directly; needs ELASTICSEARCH_KEY in the environment
    python3 scripts/kibana_bugs_dashboard.py --import \\
        [--kibana https://kibana.zephyrproject.io] [--space default]

Written for Kibana 8.5; newer versions migrate the objects on import.
"""

import argparse
import json
import os
import sys

KIBANA_VERSION = "8.5.3"

VIEW_CURRENT = "zephyr-bug-issues-current"
VIEW_HISTORY = "zephyr-bug-issues-history"
VIEW_STATS   = "zephyr-bug-stats"
DASHBOARD_ID = "zephyr-bug-backlog"

LAYER  = "layer"
LATEST = "latest: true"


# ---------------------------------------------------------------------------
# Lens columns
# ---------------------------------------------------------------------------

def _count(label, kql=None):
    """Number of documents, optionally only those matching *kql*."""
    col = {
        "label": label, "customLabel": True, "dataType": "number",
        "operationType": "count", "sourceField": "___records___",
        "isBucketed": False, "scale": "ratio",
        "params": {"emptyAsNull": False},
    }
    if kql:
        col["filter"] = {"query": kql, "language": "kuery"}
    return col


def _stat(label, operation, field):
    """A metric such as the average or median of a numeric field."""
    return {
        "label": label, "customLabel": True, "dataType": "number",
        "operationType": operation, "sourceField": field,
        "isBucketed": False, "scale": "ratio",
        "params": {"format": {"id": "number", "params": {"decimals": 0}}},
    }


def _last(label, field, arrays=False):
    """The value of *field* in the newest document of a bucket."""
    return {
        "label": label, "customLabel": True, "dataType": "string",
        "operationType": "last_value", "sourceField": field,
        "isBucketed": False, "scale": "ordinal",
        "filter": {"query": f"{field}: *", "language": "kuery"},
        "params": {"sortField": "@timestamp", "showArrayValues": arrays},
    }


def _terms(label, field, size, order_by, other=False):
    """The *size* top values of *field*, ordered by a metric column."""
    return {
        "label": label, "customLabel": True, "dataType": "string",
        "operationType": "terms", "sourceField": field,
        "isBucketed": True, "scale": "ordinal",
        "params": {
            "size": size,
            "orderBy": {"type": "column", "columnId": order_by},
            "orderDirection": "desc",
            "otherBucket": other, "missingBucket": False,
            "parentFormat": {"id": "terms"},
        },
    }


def _date_histogram(label, interval):
    return {
        "label": label, "customLabel": True, "dataType": "date",
        "operationType": "date_histogram", "sourceField": "@timestamp",
        "isBucketed": True, "scale": "interval",
        "params": {
            "interval": interval, "includeEmptyRows": True,
            "dropPartials": False,
        },
    }


def _filters(label, buckets):
    """One bucket per ``(label, kql)`` pair, in the given order."""
    return {
        "label": label, "customLabel": True, "dataType": "string",
        "operationType": "filters", "isBucketed": True, "scale": "ordinal",
        "params": {"filters": [
            {"label": name, "input": {"query": kql, "language": "kuery"}}
            for name, kql in buckets
        ]},
    }


# ---------------------------------------------------------------------------
# Panels
# ---------------------------------------------------------------------------

def _lens(panel_id, title, grid, view, vis_type, visualization, columns,
          query=""):
    """A Lens panel stored inside the dashboard.

    *columns* maps column ids to columns, buckets first: the order is the
    order in which Lens nests the aggregations.  *grid* is (x, y, w, h) on
    the 48 columns of a dashboard.
    """
    x, y, w, h = grid
    refs = [
        {"type": "index-pattern", "id": view, "name": name}
        for name in (
            "indexpattern-datasource-current-indexpattern",
            f"indexpattern-datasource-layer-{LAYER}",
        )
    ]
    attributes = {
        "title": title, "type": "lens", "visualizationType": vis_type,
        "references": refs,
        "state": {
            "visualization": visualization,
            "query": {"query": query, "language": "kuery"},
            "filters": [],
            "datasourceStates": {"indexpattern": {"layers": {LAYER: {
                "columns": columns,
                "columnOrder": list(columns),
                "incompleteColumns": {},
            }}}},
        },
    }
    return {
        "version": KIBANA_VERSION, "type": "lens",
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "panelIndex": panel_id,
        "embeddableConfig": {"attributes": attributes, "enhancements": {}},
        "title": title,
    }


def _tile(panel_id, title, grid, column):
    """A single number about the current state."""
    return _lens(
        panel_id, title, grid, VIEW_CURRENT, "lnsMetric",
        {"layerId": LAYER, "layerType": "data", "metricAccessor": "value"},
        {"value": column}, query=LATEST,
    )


def _table(panel_id, title, grid, columns, sort_by, widths=None, rows=10):
    """A table about the current state, sorted by one of its columns."""
    widths = widths or {}
    return _lens(
        panel_id, title, grid, VIEW_CURRENT, "lnsDatatable",
        {
            "layerId": LAYER, "layerType": "data",
            "columns": [
                {"columnId": c, **({"width": widths[c]} if c in widths else {})}
                for c in columns
            ],
            "sorting": {"columnId": sort_by, "direction": "desc"},
            "rowHeight": "single", "rowHeightLines": 1,
            "paging": {"size": rows, "enabled": True},
        },
        columns, query=LATEST,
    )


def _xy(panel_id, title, grid, view, series_type, columns, x, metrics,
        split=None, query=""):
    layer = {
        "layerId": LAYER, "layerType": "data", "seriesType": series_type,
        "xAccessor": x, "accessors": metrics,
    }
    if split:
        layer["splitAccessor"] = split
    return _lens(
        panel_id, title, grid, view, "lnsXY",
        {
            "legend": {"isVisible": True, "position": "right"},
            "valueLabels": "hide", "fittingFunction": "None",
            "preferredSeriesType": series_type,
            "axisTitlesVisibilitySettings":
                {"x": False, "yLeft": False, "yRight": False},
            "tickLabelsVisibilitySettings":
                {"x": True, "yLeft": True, "yRight": True},
            "gridlinesVisibilitySettings":
                {"x": False, "yLeft": True, "yRight": True},
            "layers": [layer],
        },
        columns, query=query,
    )


def _panels():
    panels = []

    # ---- Summary tiles ----
    tiles = [
        ("open",       "Open bugs",       _count("Open bugs")),
        ("high",       "High priority",   _count("High", "priority: high")),
        ("medium",     "Medium priority", _count("Medium", "priority: medium")),
        ("low",        "Low priority",    _count("Low", "priority: low")),
        ("none",       "No priority",     _count("No priority", "priority: none")),
        ("unassigned", "Unassigned",      _count("Unassigned", "categories: unassigned")),
        ("stale",      "Stale",           _count("Stale", "categories: stale")),
        ("long_open",  "Open > 365 days", _count("Open > 365 days", "categories: long_open")),
    ]
    for n, (panel_id, title, column) in enumerate(tiles):
        panels.append(_tile(panel_id, title, (n * 6, 0, 6, 5), column))

    tiles = [
        ("blockers",     "Release blockers", _count("Release blockers", "categories: release_blocker")),
        ("needs_triage", "Needs triage",     _count("Needs triage", "categories: needs_triage")),
        ("no_comments",  "No comments",      _count("No comments", "categories: no_comments")),
        ("help_wanted",  "Help wanted",      _count("Help wanted", "categories: help_wanted")),
        ("avg_age",      "Average age",      _stat("Average age (days)", "average", "age_days")),
        ("avg_idle",     "Average idle time", _stat("Average idle time (days)", "average", "idle_days")),
    ]
    for n, (panel_id, title, column) in enumerate(tiles):
        panels.append(_tile(panel_id, title, (n * 8, 5, 8, 5), column))

    # ---- Current state ----
    panels.append(_lens(
        "priority", "Open bugs by priority", (0, 10, 12, 14),
        VIEW_CURRENT, "lnsPie",
        {"shape": "donut", "layers": [{
            "layerId": LAYER, "layerType": "data",
            "primaryGroups": ["priority"], "metric": "bugs",
            "numberDisplay": "value", "categoryDisplay": "default",
            "legendDisplay": "default", "nestedLegend": False,
        }]},
        {
            "priority": _terms("Priority", "priority", 5, "bugs"),
            "bugs": _count("Bugs"),
        },
        query=LATEST,
    ))
    panels.append(_xy(
        "areas", "Open bugs by area and priority (top 20 areas)",
        (12, 10, 24, 14), VIEW_CURRENT, "bar_horizontal_stacked",
        {
            "area": _terms("Area", "areas", 20, "bugs"),
            "priority": _terms("Priority", "priority", 5, "bugs"),
            "bugs": _count("Bugs"),
        },
        x="area", metrics=["bugs"], split="priority", query=LATEST,
    ))
    panels.append(_xy(
        "age", "Open bugs by age", (36, 10, 12, 14), VIEW_CURRENT, "bar",
        {
            "age": _filters("Age", [
                ("< 30 days",      "age_days < 30"),
                ("30 - 90 days",   "age_days >= 30 and age_days < 90"),
                ("90 - 180 days",  "age_days >= 90 and age_days < 180"),
                ("180 - 365 days", "age_days >= 180 and age_days <= 365"),
                ("> 365 days",     "age_days > 365"),
            ]),
            "bugs": _count("Bugs"),
        },
        x="age", metrics=["bugs"], query=LATEST,
    ))

    # ---- Trends ----
    panels.append(_xy(
        "daily", "Open bugs per day by priority", (0, 24, 24, 12),
        VIEW_HISTORY, "bar_stacked",
        {
            "priority": _terms("Priority", "priority", 5, "bugs"),
            "day": _date_histogram("Day", "1d"),
            "bugs": _count("Bugs"),
        },
        x="day", metrics=["bugs"], split="priority",
    ))
    priority_runs = {
        "time": _date_histogram("Time", "auto"),
        "total": _stat("Open bugs", "median", "total"),
        "high": _stat("High", "median", "num_high"),
        "medium": _stat("Medium", "median", "num_medium"),
        "low": _stat("Low", "median", "num_low"),
        "none": _stat("No priority", "median", "no_priority"),
    }
    panels.append(_xy(
        "runs_priority", "Long-term trend: priority (all bugs, per run)",
        (24, 24, 24, 12), VIEW_STATS, "line", priority_runs,
        x="time", metrics=["total", "high", "medium", "low", "none"],
    ))
    backlog_runs = {
        "time": _date_histogram("Time", "auto"),
        "unassigned": _stat("Unassigned", "median", "unassigned"),
        "stale": _stat("Stale", "median", "num_stale"),
        "long_open": _stat("Open > 365 days", "median", "long_open"),
        "no_comments": _stat("No comments", "median", "no_comments"),
        "needs_triage": _stat("Needs triage", "median", "needs_triage"),
    }
    panels.append(_xy(
        "runs_backlog", "Long-term trend: backlog health (all bugs, per run)",
        (0, 36, 24, 12), VIEW_STATS, "line", backlog_runs,
        x="time",
        metrics=["unassigned", "stale", "long_open", "no_comments",
                 "needs_triage"],
    ))

    # ---- Who and when ----
    panels.append(_table(
        "milestones", "Milestones", (24, 36, 24, 12),
        {
            "milestone": _terms("Milestone", "milestone", 30, "bugs"),
            "bugs": _count("Bugs"),
            "high": _count("High", "priority: high"),
            "blockers": _count("Release blockers", "categories: release_blocker"),
            "unassigned": _count("Unassigned", "categories: unassigned"),
        },
        sort_by="bugs",
    ))
    panels.append(_table(
        "assignees", "Assignees", (0, 48, 28, 14),
        {
            "assignee": _terms("Assignee", "assignees", 200, "bugs"),
            "bugs": _count("Bugs"),
            "high": _count("High", "priority: high"),
            "medium": _count("Medium", "priority: medium"),
            "stale": _count("Stale", "categories: stale"),
            "long_open": _count("Open > 365 days", "categories: long_open"),
            "age": _stat("Average age (days)", "average", "age_days"),
        },
        sort_by="bugs",
    ))
    panels.append(_table(
        "reporters", "Reporters", (28, 48, 20, 14),
        {
            "reporter": _terms("Reporter", "author", 200, "bugs"),
            "bugs": _count("Bugs"),
            "high": _count("High", "priority: high"),
            "no_comments": _count("No comments", "categories: no_comments"),
        },
        sort_by="bugs",
    ))

    # ---- Bug list ----
    # One row per bug.  A Lens table and not a saved search: the saved search
    # panel of Kibana 8.5 shows "Aborted" until the dashboard is refreshed.
    panels.append(_table(
        "list", "Open bugs", (0, 62, 48, 22),
        {
            "issue": _terms("Issue", "url", 1000, "age"),
            "title": _last("Title", "title.keyword"),
            "priority": _last("Priority", "priority"),
            "areas": _last("Areas", "areas", arrays=True),
            "assignees": _last("Assignees", "assignees", arrays=True),
            "age": _stat("Age (days)", "max", "age_days"),
            "idle": _stat("Idle (days)", "max", "idle_days"),
            "comments": _stat("Comments", "max", "comment_count"),
            "milestone": _last("Milestone", "milestone"),
        },
        sort_by="age", rows=20,
        widths={"issue": 410, "title": 400, "priority": 90, "age": 100,
                "idle": 100, "comments": 100, "milestone": 110},
    ))
    return panels


# ---------------------------------------------------------------------------
# Saved objects
# ---------------------------------------------------------------------------

def _saved_object(obj_type, obj_id, version, attributes, references=()):
    return {
        "type": obj_type, "id": obj_id,
        "attributes": attributes, "references": list(references),
        "migrationVersion": {obj_type: version},
        "coreMigrationVersion": KIBANA_VERSION,
    }


def _data_view(view_id, name, pattern, time_field=None, formats=None):
    attributes = {"title": pattern, "name": name}
    if time_field:
        attributes["timeFieldName"] = time_field
    if formats:
        attributes["fieldFormatMap"] = json.dumps(formats)
    return _saved_object("index-pattern", view_id, "8.0.0", attributes)


def _controls(fields):
    """Drop-down filters above the dashboard, for ``(field, title)`` pairs."""
    panels, refs = {}, []
    for order, (field, title) in enumerate(fields):
        control_id = f"control-{field}"
        panels[control_id] = {
            "order": order, "width": "medium", "grow": True,
            "type": "optionsListControl",
            "explicitInput": {
                "id": control_id, "fieldName": field, "title": title,
                "enhancements": {},
            },
        }
        refs.append({
            "type": "index-pattern", "id": VIEW_CURRENT,
            "name": f"controlGroup_{control_id}:optionsListDataView",
        })
    group = {
        "chainingSystem": "HIERARCHICAL", "controlStyle": "oneLine",
        "ignoreParentSettingsJSON": json.dumps({
            "ignoreFilters": False, "ignoreQuery": False,
            "ignoreTimerange": False, "ignoreValidations": False,
        }),
        "panelsJSON": json.dumps(panels),
    }
    return group, refs


def build_objects(repo, issues_pattern, stats_pattern):
    """Return the saved objects, referenced objects before their users."""
    # Show the address of an issue as a link.  The link is the row key of
    # the bug list: a Lens table of Kibana 8.5 ignores the URL and label
    # templates of the format, so the issue number cannot be made a link.
    formats = {"url": {"id": "url"}}
    views = [
        _data_view(VIEW_CURRENT, "Zephyr bugs (current state)",
                   issues_pattern, formats=formats),
        _data_view(VIEW_HISTORY, "Zephyr bugs (daily history)",
                   issues_pattern, "@timestamp", formats),
        _data_view(VIEW_STATS, "Zephyr bugs (run statistics)",
                   stats_pattern, "@timestamp"),
    ]

    panels = _panels()
    controls, references = _controls([
        ("priority", "Priority"), ("areas", "Area"),
        ("assignees", "Assignee"), ("milestone", "Milestone"),
    ])
    # Kibana keeps the references of the panels on the dashboard as well,
    # prefixed with the id of the panel.
    for panel in panels:
        panel_id = panel["panelIndex"]
        for ref in panel["embeddableConfig"]["attributes"]["references"]:
            references.append({**ref, "name": f"{panel_id}:{ref['name']}"})

    dashboard = _saved_object(
        "dashboard", DASHBOARD_ID, "8.5.0",
        {
            "title": "Zephyr Bug Backlog",
            "description": (
                f"Open bugs of {repo}, uploaded by scripts/analyze_bugs.py.  "
                "Generated by scripts/kibana_bugs_dashboard.py: change it "
                "there, an import replaces edits made in Kibana."
            ),
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({
                "useMargins": True, "syncColors": True,
                "syncTooltips": False, "hidePanelTitles": False,
            }),
            "controlGroupInput": controls,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": "", "language": "kuery"}, "filter": [],
            })},
            "timeRestore": True, "timeFrom": "now-90d", "timeTo": "now",
            "refreshInterval": {"pause": True, "value": 0},
            "version": 1,
        },
        references,
    )
    return views + [dashboard]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _import(ndjson, kibana, space, key):
    import requests

    base = kibana.rstrip("/")
    if space and space != "default":
        base += f"/s/{space}"
    resp = requests.post(
        f"{base}/api/saved_objects/_import",
        params={"overwrite": "true"},
        headers={"Authorization": f"ApiKey {key}", "kbn-xsrf": "true"},
        files={"file": ("bugs_dashboard.ndjson", ndjson, "application/ndjson")},
        timeout=60,
    )
    resp.raise_for_status()
    result = resp.json()
    if not result.get("success"):
        sys.exit(f"Import failed: {json.dumps(result.get('errors'), indent=2)}")
    print(f"Imported {result.get('successCount')} objects: "
          f"{base}/app/dashboards#/view/{DASHBOARD_ID}")


def parse_args():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False,
    )
    parser.add_argument(
        "--org", default="zephyrproject-rtos",
        help="GitHub organisation (default: zephyrproject-rtos).",
    )
    parser.add_argument(
        "--repo", default="zephyr",
        help="GitHub repository name (default: zephyr).",
    )
    parser.add_argument(
        "--issues-pattern", default="zephyr-bug-issues-*", metavar="PATTERN",
        help="Index pattern of the issues index (default: zephyr-bug-issues-*).",
    )
    parser.add_argument(
        "--stats-pattern", default="zephyr-bug-stats-*", metavar="PATTERN",
        help="Index pattern of the stats index (default: zephyr-bug-stats-*).",
    )
    parser.add_argument(
        "--output", default=None, metavar="FILE",
        help="Write the saved objects to this NDJSON file.",
    )
    parser.add_argument(
        "--import", dest="do_import", action="store_true", default=False,
        help="Import the saved objects into Kibana, replacing existing ones.",
    )
    parser.add_argument(
        "--kibana", default="https://kibana.zephyrproject.io", metavar="URL",
        help="Kibana server (default: https://kibana.zephyrproject.io).",
    )
    parser.add_argument(
        "--space", default="default",
        help="Kibana space to import into (default: default).",
    )
    args = parser.parse_args()
    if not args.output and not args.do_import:
        parser.error("nothing to do: pass --output and/or --import")
    return args


def main():
    args = parse_args()
    objects = build_objects(
        f"{args.org}/{args.repo}", args.issues_pattern, args.stats_pattern)
    ndjson = "".join(json.dumps(obj) + "\n" for obj in objects)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(ndjson)
        print(f"Saved objects written to {args.output}")

    if args.do_import:
        key = os.environ.get("ELASTICSEARCH_KEY")
        if not key:
            sys.exit("ELASTICSEARCH_KEY is not set in the environment.")
        _import(ndjson, args.kibana, args.space, key)


if __name__ == "__main__":
    main()
