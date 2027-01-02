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

Written for Kibana 8.5; newer versions migrate the objects on import.  The
panel and saved object helpers are in ``kibana_utils.py``.
"""

import argparse

import kibana_utils as kb
from kibana_utils import count, date_histogram, filters, last, stat, terms

VIEW_CURRENT = "zephyr-bug-issues-current"
VIEW_HISTORY = "zephyr-bug-issues-history"
VIEW_STATS   = "zephyr-bug-stats"
DASHBOARD_ID = "zephyr-bug-backlog"

LATEST = "latest: true"


# ---------------------------------------------------------------------------
# Panels
# ---------------------------------------------------------------------------

def _tile(panel_id, title, grid, column):
    """A single number about the current state."""
    return kb.tile(panel_id, title, grid, VIEW_CURRENT, column, query=LATEST)


def _table(panel_id, title, grid, columns, sort_by, widths=None, rows=10):
    """A table about the current state, sorted by one of its columns."""
    return kb.table(panel_id, title, grid, VIEW_CURRENT, columns, sort_by,
                    widths=widths, rows=rows, query=LATEST)


def _panels():
    panels = []

    # ---- Summary tiles ----
    tiles = [
        ("open",       "Open bugs",       count("Open bugs")),
        ("high",       "High priority",   count("High", "priority: high")),
        ("medium",     "Medium priority", count("Medium", "priority: medium")),
        ("low",        "Low priority",    count("Low", "priority: low")),
        ("none",       "No priority",     count("No priority", "priority: none")),
        ("unassigned", "Unassigned",      count("Unassigned", "categories: unassigned")),
        ("stale",      "Stale",           count("Stale", "categories: stale")),
        ("long_open",  "Open > 365 days", count("Open > 365 days", "categories: long_open")),
    ]
    for n, (panel_id, title, column) in enumerate(tiles):
        panels.append(_tile(panel_id, title, (n * 6, 0, 6, 5), column))

    tiles = [
        ("blockers",     "Release blockers", count("Release blockers", "categories: release_blocker")),
        ("needs_triage", "Needs triage",     count("Needs triage", "categories: needs_triage")),
        ("no_comments",  "No comments",      count("No comments", "categories: no_comments")),
        ("help_wanted",  "Help wanted",      count("Help wanted", "categories: help_wanted")),
        ("avg_age",      "Average age",      stat("Average age (days)", "average", "age_days")),
        ("avg_idle",     "Average idle time", stat("Average idle time (days)", "average", "idle_days")),
    ]
    for n, (panel_id, title, column) in enumerate(tiles):
        panels.append(_tile(panel_id, title, (n * 8, 5, 8, 5), column))

    # ---- Current state ----
    panels.append(kb.lens(
        "priority", "Open bugs by priority", (0, 10, 12, 14),
        VIEW_CURRENT, "lnsPie",
        {"shape": "donut", "layers": [{
            "layerId": kb.LAYER, "layerType": "data",
            "primaryGroups": ["priority"], "metric": "bugs",
            "numberDisplay": "value", "categoryDisplay": "default",
            "legendDisplay": "default", "nestedLegend": False,
        }]},
        {
            "priority": terms("Priority", "priority", 5, "bugs"),
            "bugs": count("Bugs"),
        },
        query=LATEST,
    ))
    panels.append(kb.xy(
        "areas", "Open bugs by area and priority (top 20 areas)",
        (12, 10, 24, 14), VIEW_CURRENT, "bar_horizontal_stacked",
        {
            "area": terms("Area", "areas", 20, "bugs"),
            "priority": terms("Priority", "priority", 5, "bugs"),
            "bugs": count("Bugs"),
        },
        x="area", metrics=["bugs"], split="priority", query=LATEST,
    ))
    panels.append(kb.xy(
        "age", "Open bugs by age", (36, 10, 12, 14), VIEW_CURRENT, "bar",
        {
            "age": filters("Age", [
                ("< 30 days",      "age_days < 30"),
                ("30 - 90 days",   "age_days >= 30 and age_days < 90"),
                ("90 - 180 days",  "age_days >= 90 and age_days < 180"),
                ("180 - 365 days", "age_days >= 180 and age_days <= 365"),
                ("> 365 days",     "age_days > 365"),
            ]),
            "bugs": count("Bugs"),
        },
        x="age", metrics=["bugs"], query=LATEST,
    ))

    # ---- Trends ----
    panels.append(kb.xy(
        "daily", "Open bugs per day by priority", (0, 24, 24, 12),
        VIEW_HISTORY, "bar_stacked",
        {
            "priority": terms("Priority", "priority", 5, "bugs"),
            "day": date_histogram("Day", "1d"),
            "bugs": count("Bugs"),
        },
        x="day", metrics=["bugs"], split="priority",
    ))
    priority_runs = {
        "time": date_histogram("Time", "auto"),
        "total": stat("Open bugs", "median", "total"),
        "high": stat("High", "median", "num_high"),
        "medium": stat("Medium", "median", "num_medium"),
        "low": stat("Low", "median", "num_low"),
        "none": stat("No priority", "median", "no_priority"),
    }
    panels.append(kb.xy(
        "runs_priority", "Long-term trend: priority (all bugs, per run)",
        (24, 24, 24, 12), VIEW_STATS, "line", priority_runs,
        x="time", metrics=["total", "high", "medium", "low", "none"],
    ))
    backlog_runs = {
        "time": date_histogram("Time", "auto"),
        "unassigned": stat("Unassigned", "median", "unassigned"),
        "stale": stat("Stale", "median", "num_stale"),
        "long_open": stat("Open > 365 days", "median", "long_open"),
        "no_comments": stat("No comments", "median", "no_comments"),
        "needs_triage": stat("Needs triage", "median", "needs_triage"),
    }
    panels.append(kb.xy(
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
            "milestone": terms("Milestone", "milestone", 30, "bugs"),
            "bugs": count("Bugs"),
            "high": count("High", "priority: high"),
            "blockers": count("Release blockers", "categories: release_blocker"),
            "unassigned": count("Unassigned", "categories: unassigned"),
        },
        sort_by="bugs",
    ))
    panels.append(_table(
        "assignees", "Assignees", (0, 48, 28, 14),
        {
            "assignee": terms("Assignee", "assignees", 200, "bugs"),
            "bugs": count("Bugs"),
            "high": count("High", "priority: high"),
            "medium": count("Medium", "priority: medium"),
            "stale": count("Stale", "categories: stale"),
            "long_open": count("Open > 365 days", "categories: long_open"),
            "age": stat("Average age (days)", "average", "age_days"),
        },
        sort_by="bugs",
    ))
    panels.append(_table(
        "reporters", "Reporters", (28, 48, 20, 14),
        {
            "reporter": terms("Reporter", "author", 200, "bugs"),
            "bugs": count("Bugs"),
            "high": count("High", "priority: high"),
            "no_comments": count("No comments", "categories: no_comments"),
        },
        sort_by="bugs",
    ))

    # ---- Bug list ----
    # One row per bug.  A Lens table and not a saved search: the saved search
    # panel of Kibana 8.5 shows "Aborted" until the dashboard is refreshed.
    panels.append(_table(
        "list", "Open bugs", (0, 62, 48, 22),
        {
            "issue": terms("Issue", "url", 1000, "age"),
            "title": last("Title", "title.keyword"),
            "priority": last("Priority", "priority"),
            "areas": last("Areas", "areas", arrays=True),
            "assignees": last("Assignees", "assignees", arrays=True),
            "age": stat("Age (days)", "max", "age_days"),
            "idle": stat("Idle (days)", "max", "idle_days"),
            "comments": stat("Comments", "max", "comment_count"),
            "milestone": last("Milestone", "milestone"),
        },
        sort_by="age", rows=20,
        widths={"issue": 410, "title": 400, "priority": 90, "age": 100,
                "idle": 100, "comments": 100, "milestone": 110},
    ))
    return panels


# ---------------------------------------------------------------------------
# Saved objects
# ---------------------------------------------------------------------------

def build_objects(repo, issues_pattern, stats_pattern):
    """Return the saved objects, referenced objects before their users."""
    # Show the address of an issue as a link.  The link is the row key of
    # the bug list: a Lens table of Kibana 8.5 ignores the URL and label
    # templates of the format, so the issue number cannot be made a link.
    formats = {"url": {"id": "url"}}
    views = [
        kb.data_view(VIEW_CURRENT, "Zephyr bugs (current state)",
                     issues_pattern, formats=formats),
        kb.data_view(VIEW_HISTORY, "Zephyr bugs (daily history)",
                     issues_pattern, "@timestamp", formats),
        kb.data_view(VIEW_STATS, "Zephyr bugs (run statistics)",
                     stats_pattern, "@timestamp"),
    ]

    dashboard = kb.dashboard(
        DASHBOARD_ID, "Zephyr Bug Backlog",
        (
            f"Open bugs of {repo}, uploaded by scripts/analyze_bugs.py.  "
            "Generated by scripts/kibana_bugs_dashboard.py: change it "
            "there, an import replaces edits made in Kibana."
        ),
        _panels(),
        kb.controls(VIEW_CURRENT, [
            ("priority", "Priority"), ("areas", "Area"),
            ("assignees", "Assignee"), ("milestone", "Milestone"),
        ]),
    )
    return views + [dashboard]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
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
    kb.add_arguments(parser)
    args = parser.parse_args()

    objects = build_objects(
        f"{args.org}/{args.repo}", args.issues_pattern, args.stats_pattern)
    kb.write_or_import(parser, args, objects, DASHBOARD_ID)


if __name__ == "__main__":
    main()
