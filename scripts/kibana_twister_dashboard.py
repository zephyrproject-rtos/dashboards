#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
"""Create the Kibana dashboard for the data that twister_summary.py uploads.

The dashboard and its data views are generated here and imported through
the Kibana saved objects API, so that the dashboard can be recreated or
changed from this file instead of by hand in Kibana.  Importing again
replaces the objects, which have fixed ids (``zephyr-twister-*``); edits
made to them in Kibana are lost.

Three data views are created:

- latest run    : the suites index without a time field.  Its panels show
                  the suites of the newest run (``latest: true``) whatever
                  the time range of the dashboard is.
- run history   : the same index with ``@timestamp`` as time field.
- run statistics: the stats index, one document per run.

Usage
-----
    # Write the saved objects to a file (import it under Stack Management)
    python3 scripts/kibana_twister_dashboard.py --output twister_dashboard.ndjson

    # Or import them directly; needs ELASTICSEARCH_KEY in the environment
    python3 scripts/kibana_twister_dashboard.py --import \\
        [--kibana https://kibana.zephyrproject.io] [--space default]

Written for Kibana 8.5; newer versions migrate the objects on import.  The
panel and saved object helpers are in ``kibana_utils.py``.
"""

import argparse

import kibana_utils as kb
from kibana_utils import count, date_histogram, last, stat, terms, unique

VIEW_CURRENT = "zephyr-twister-suites-current"
VIEW_HISTORY = "zephyr-twister-suites-history"
VIEW_STATS   = "zephyr-twister-stats"
DASHBOARD_ID = "zephyr-twister-results"

LATEST   = "latest: true"
FAILING  = "status: (failed or error)"
EXECUTED = "executed: true"
NOT_RUN  = 'status: "not run"'

# Suite statuses in the order they are listed and stacked, as (value of the
# status field, label, colour, field of the stats index).  A chart shows them
# as one series each, because that is what Lens 8.5 lets a colour be given
# to: the values of a field get the colours of a palette in the order they
# happen to come.
STATUSES = [
    ("passed",   "Passed",   "#0aac23", "passed"),
    ("failed",   "Failed",   "#dc3c3d", "failed"),
    ("error",    "Error",    "#f18a59", "error"),
    ("skipped",  "Skipped",  "#fbb315", "skipped"),
    ("filtered", "Filtered", "#c2c2c2", "filtered"),
    ("not run",  "Not run",  "#8a8a8a", "not_run"),
]
STATUS_COLORS = {status: color for status, _, color, _ in STATUSES}

STATUS_LEGEND = """\
A **suite** is a test on one platform.

| Status | Meaning |
|---|---|
| passed | Built and executed successfully. |
| failed | Built and executed, with unexpected results. |
| error | A runtime or infrastructure error during execution. |
| skipped | Explicitly skipped, for instance because the image does not fit the board. |
| filtered | Filtered out for this platform or configuration, and not built. |
| not run | Built but not executed: no hardware or simulator for the platform. |

The **pass rate** is passed / (passed + failed + error): suites that were not
executed do not count.

**Times** are seconds of machine time.  A runner builds several suites at
once, so a run takes far less on the clock.

The panels above *History* show the newest run, whatever the time range.
The history charts show whole runs, with the median where several runs
share a bar or point, and are empty while a filter is set.  The table of
runs follows the filters.

The number of different tests or platforms is an estimate where it is in
the thousands.
"""

INSIGHT_LEGEND = """\
The *Insight* filter at the top shows the suites of one insight.

| Insight | Meaning |
|---|---|
| bad_filter | The test is filtered on every platform, so it is never built. Its filter may be too broad. |
| never_executed | The test is filtered on some platforms and only built on the others. |
| build_only | The test is built on every platform it has, and executed on none. |
| single_platform | The test is executed on one platform only. |
| flaky | The suite was retried. |
| slow_build | The build time is more than two standard deviations above the mean of the run. |
| slow_execution | The same, for the execution time. |
| no_testcases | The suite was executed but reported no test case. |
"""


# ---------------------------------------------------------------------------
# Columns
# ---------------------------------------------------------------------------

def _pass_rate():
    """Share of the executed suites that passed, in percent."""
    return stat("Pass rate (%)", "average", "pass_pct", decimals=1)


def _status_counts():
    """One column per status with the number of suites in it."""
    return {
        field: count(label, f'status: "{status}"')
        for status, label, _, field in STATUSES
    }


def _status_colors():
    return {field: color for _, _, color, field in STATUSES}


def _seconds(label, operation, field, **params):
    return stat(f"{label} (s)", operation, field, **params)


# ---------------------------------------------------------------------------
# Panels
# ---------------------------------------------------------------------------

def _number(panel_id, grid, column):
    """A single number about the newest run.

    Not a tile: it would show 25.9K for both 25,899 executed and 25,898
    passed suites.
    """
    return kb.number(panel_id, column["label"], grid, VIEW_CURRENT, column,
                     query=LATEST)


def _table(panel_id, title, grid, columns, sort_by, widths=None, rows=10,
           query=None):
    """A table about the newest run, sorted by one of its columns."""
    query = f"{LATEST} and {query}" if query else LATEST
    return kb.table(panel_id, title, grid, VIEW_CURRENT, columns, sort_by,
                    widths=widths, rows=rows, query=query)


def _time_table(panel_id, title, grid, key_label, field, extra=None):
    """Where the machine time goes, by the values of *field*."""
    return _table(
        panel_id, title, grid,
        {
            "key": terms(key_label, field, 300, "total"),
            **(extra or {}),
            "suites": count("Suites"),
            "total": _seconds("Total", "sum", "total_time"),
            "build": _seconds("Build", "sum", "build_time"),
            "build_avg": _seconds("Build mean", "average", "build_time", decimals=1),
            "build_med": _seconds("Build median", "median", "build_time", decimals=1),
            "build_max": _seconds("Build max", "max", "build_time", decimals=1),
            "runs": count("Executions", "execution_time: *"),
            "exec": _seconds("Exec", "sum", "execution_time"),
            "exec_avg": _seconds("Exec mean", "average", "execution_time", decimals=1),
            "exec_max": _seconds("Exec max", "max", "execution_time", decimals=1),
        },
        sort_by="total", widths={"key": 380},
    )


def _phase_table(panel_id, title, grid, field):
    """Statistics of the build or execution time of the newest run."""
    return _table(
        panel_id, title, grid,
        {
            "samples": count("Suites", f"{field}: *"),
            "total": _seconds("Total", "sum", field),
            "mean": _seconds("Mean", "average", field, decimals=1),
            "median": _seconds("Median", "median", field, decimals=1),
            "p95": _seconds("95th percentile", "percentile", field,
                            decimals=1, percentile=95),
            "max": _seconds("Max", "max", field, decimals=1),
        },
        sort_by="total",
    )


def _panels():
    panels = []
    y = 0

    # ---- The run ----
    panels.append(_table(
        "run", "Latest run", (0, y, 48, 5),
        {
            "run": terms("Workflow run", "run_url", 5, "suites"),
            "label": last("Started (UTC) and Zephyr version", "run_label"),
            "files": unique("Result files", "runner"),
            "subsets": stat("Subsets", "max", "subsets"),
            "suites": count("Suites"),
            "tests": unique("Tests", "name"),
            "platforms": unique("Platforms", "platform"),
        },
        sort_by="suites", widths={"run": 520, "label": 380},
    ))
    y += 5

    # ---- Summary numbers ----
    numbers = [
        ("suites",    count("Suites built")),
        ("executed",  count("Suites executed", EXECUTED)),
        ("not_run",   count("Not run (build only)", NOT_RUN)),
        ("testcases", stat("Test cases", "sum", "testcases")),
        ("passed",    count("Suites passed", "status: passed")),
        ("failed",    count("Suites failed / error", FAILING)),
        ("filtered",  count("Filtered / skipped", "status: (filtered or skipped)")),
        ("pass_rate", stat("Pass rate (executed only, %)", "average",
                           "pass_pct", decimals=2)),
    ]
    for n, (panel_id, column) in enumerate(numbers):
        panels.append(_number(panel_id, (n * 6, y, 6, 5), column))
    y += 5

    # ---- Needs attention ----
    panels.append(_table(
        "failing_tests", "Top failing tests", (0, y, 17, 15),
        {
            "test": terms("Test", "name", 100, "suites"),
            "suites": count("Failing platforms"),
        },
        sort_by="suites", query=FAILING,
    ))
    panels.append(_table(
        "failing_platforms", "Platforms with most failures", (17, y, 15, 15),
        {
            "platform": terms("Platform", "platform", 100, "suites"),
            "suites": count("Failing suites"),
        },
        sort_by="suites", query=FAILING,
    ))
    panels.append(_table(
        "insights", "Insights", (32, y, 16, 15),
        {
            "insight": terms("Insight", "insights", 20, "suites"),
            "tests": unique("Tests", "name"),
            "suites": count("Suites"),
        },
        sort_by="suites",
    ))
    y += 15

    # ---- Status ----
    panels.append(kb.xy(
        "arch_status", "Suites by architecture and status", (0, y, 24, 14),
        VIEW_CURRENT, "bar_horizontal_stacked",
        {"arch": terms("Architecture", "arch", 30, "passed"), **_status_counts()},
        x="arch", metrics=[field for _, _, _, field in STATUSES],
        query=LATEST, colors=_status_colors(),
    ))
    panels.append(kb.xy(
        "area_status", "Suites by test area and status (top 20 areas)",
        (24, y, 24, 14), VIEW_CURRENT, "bar_horizontal_stacked",
        {"area": terms("Test area", "area", 20, "passed"), **_status_counts()},
        x="area", metrics=[field for _, _, _, field in STATUSES],
        query=LATEST, colors=_status_colors(),
    ))
    y += 14

    results = {
        "built": count("Built"),
        "ran": count("Ran", EXECUTED),
        "pass_rate": _pass_rate(),
        **_status_counts(),
    }
    panels.append(_table(
        "arch", "Results by architecture", (0, y, 28, 21),
        {
            "arch": terms("Architecture", "arch", 50, "built"),
            **results,
            "cases": stat("Test cases", "sum", "testcases"),
            "cases_passed": stat("Test cases passed", "sum", "testcases_passed"),
        },
        sort_by="built", rows=15,
    ))
    panels.append(_table(
        "toolchain", "Results by toolchain", (28, y, 20, 21),
        {"toolchain": terms("Toolchain", "toolchain", 50, "built"), **results},
        sort_by="built", rows=15,
    ))
    y += 21

    panels.append(_table(
        "platforms", "Results by board / platform", (0, y, 48, 18),
        {
            "platform": terms("Platform", "platform", 3000, "built"),
            "arch": last("Architecture", "arch"),
            **results,
            "cases": stat("Test cases", "sum", "testcases"),
            "cases_passed": stat("Test cases passed", "sum", "testcases_passed"),
            "build": _seconds("Build", "sum", "build_time"),
            "exec": _seconds("Exec", "sum", "execution_time"),
        },
        sort_by="built", widths={"platform": 300},
    ))
    y += 18

    panels.append(_table(
        "tests", "Results by test", (0, y, 48, 18),
        {
            "test": terms("Test", "name", 10000, "built"),
            "path": last("Path", "path"),
            **results,
            "retries": stat("Retries", "sum", "retries"),
        },
        sort_by="built", widths={"test": 380, "path": 340},
    ))
    y += 18

    # ---- Failures ----
    panels.append(_table(
        "failures", "Failed / error suites", (0, y, 48, 14),
        {
            "suite": terms("Suite", "instance", 1000, "cases"),
            "status": last("Status", "status"),
            "reason": last("Reason", "reason"),
            "retries": stat("Retries", "max", "retries"),
            "cases": stat("Failed test cases", "max", "testcases_failed"),
            "names": last("Failed test cases (first 50)", "failed_testcases",
                          arrays=True),
            "runner": last("Runner", "runner"),
            "source": last("Source", "path_url"),
        },
        sort_by="cases", query=FAILING,
        widths={"suite": 420, "status": 80, "reason": 160, "retries": 80,
                "cases": 140, "names": 500, "runner": 110},
    ))
    y += 14

    panels.append(_table(
        "flagged", "Tests with an insight", (0, y, 48, 18),
        {
            "insight": terms("Insight", "insights", 20, "suites"),
            "test": terms("Test", "name", 3000, "suites"),
            "path": last("Path", "path"),
            "suites": count("Suites"),
            "filtered": count("Filtered", "status: filtered"),
            "not_run": count("Not run", NOT_RUN),
            "skipped": count("Skipped", "status: skipped"),
            "retries": stat("Retries", "sum", "retries"),
            "build_max": _seconds("Build max", "max", "build_time", decimals=1),
            "exec_max": _seconds("Exec max", "max", "execution_time", decimals=1),
        },
        sort_by="suites",
        widths={"insight": 140, "test": 380, "path": 340},
    ))
    y += 18

    # ---- Time ----
    panels.append(_phase_table(
        "build_stats", "Build time of a suite", (0, y, 24, 5), "build_time"))
    panels.append(_phase_table(
        "exec_stats", "Execution time of a suite", (24, y, 24, 5),
        "execution_time"))
    y += 5

    time_columns = {
        "build": _seconds("Build", "sum", "build_time"),
        "exec": _seconds("Execution", "sum", "execution_time"),
    }
    panels.append(kb.xy(
        "area_time", "Machine time by test area (top 20, seconds)",
        (0, y, 24, 14), VIEW_CURRENT, "bar_horizontal_stacked",
        {"area": terms("Test area", "area", 20, "build"), **time_columns},
        x="area", metrics=["build", "exec"], query=LATEST,
    ))
    panels.append(kb.xy(
        "runner_time", "Machine time by runner (seconds)",
        (24, y, 24, 14), VIEW_CURRENT, "bar_stacked",
        {"runner": terms("Runner", "runner", 100, "build"), **time_columns},
        x="runner", metrics=["build", "exec"], query=LATEST,
    ))
    y += 14

    panels.append(_time_table(
        "test_time", "Time by test", (0, y, 48, 18), "Test", "name"))
    y += 18
    panels.append(_time_table(
        "platform_time", "Time by board / platform", (0, y, 48, 18),
        "Platform", "platform", extra={"arch": last("Architecture", "arch")}))
    y += 18

    panels.append(_table(
        "slow_builds", "Slowest builds", (0, y, 24, 18),
        {
            "suite": terms("Suite", "instance", 50, "time"),
            "status": last("Status", "status"),
            "time": _seconds("Build", "max", "build_time", decimals=1),
        },
        sort_by="time", widths={"status": 90, "time": 110},
    ))
    panels.append(_table(
        "slow_execs", "Slowest executions", (24, y, 24, 18),
        {
            "suite": terms("Suite", "instance", 50, "time"),
            "status": last("Status", "status"),
            "time": _seconds("Exec", "max", "execution_time", decimals=1),
        },
        sort_by="time", widths={"status": 90, "time": 110},
    ))
    y += 18

    panels.append(_table(
        "runners", "Runners", (0, y, 48, 18),
        {
            "runner": terms("Runner", "runner", 200, "total"),
            "suites": count("Suites"),
            "ran": count("Ran", EXECUTED),
            "not_run": count("Not run", NOT_RUN),
            "failures": count("Failures", FAILING),
            "total": _seconds("Total", "sum", "total_time"),
            "build": _seconds("Build", "sum", "build_time"),
            "exec": _seconds("Exec", "sum", "execution_time"),
            "slowest": _seconds("Slowest suite", "max", "total_time", decimals=1),
        },
        sort_by="total",
    ))
    y += 18

    # ---- History ----
    # One row per run, and not a chart over time: a bucket of a date
    # histogram that holds two runs would add their suites up.
    panels.append(kb.table(
        "runs", "History: runs in the time range", (0, y, 48, 18), VIEW_HISTORY,
        {
            "run": terms("Started (UTC) and Zephyr version", "run_label", 500),
            "url": last("Workflow run", "run_url"),
            "files": unique("Result files", "runner"),
            "built": count("Suites"),
            "ran": count("Ran", EXECUTED),
            "passed": count("Passed", "status: passed"),
            "failed": count("Failed", "status: failed"),
            "error": count("Error", "status: error"),
            "pass_rate": _pass_rate(),
            "flaky": count("Flaky", "insights: flaky"),
            "total": _seconds("Machine time", "sum", "total_time"),
        },
        sort_by="run", widths={"run": 360, "url": 470},
    ))
    y += 18

    time = {"time": date_histogram("Time", "auto")}
    panels.append(kb.xy(
        "runs_status", "History of whole runs: suites by status",
        (0, y, 24, 12), VIEW_STATS, "bar_stacked",
        {**time, **{
            field: stat(label, "median", field)
            for _, label, _, field in STATUSES
        }},
        x="time", metrics=[field for _, _, _, field in STATUSES],
        colors=_status_colors(),
    ))
    panels.append(kb.xy(
        "runs_pass_rate", "History of whole runs: pass rate (%)", (24, y, 24, 12),
        VIEW_STATS, "line",
        {**time, "pass_rate": stat("Pass rate (%)", "median", "pass_rate",
                                   decimals=2)},
        x="time", metrics=["pass_rate"], fitting="Linear",
    ))
    y += 12
    panels.append(kb.xy(
        "runs_failures", "History of whole runs: failures", (0, y, 24, 12),
        VIEW_STATS, "line",
        {
            **time,
            "failures": stat("Failed / error suites", "median", "failures"),
            "tests": stat("Failing tests", "median", "failing_tests"),
            "platforms": stat("Failing platforms", "median", "failing_platforms"),
            "flaky": stat("Flaky suites", "median", "flaky"),
        },
        x="time", metrics=["failures", "tests", "platforms", "flaky"],
        colors={"failures": STATUS_COLORS["failed"]}, fitting="Linear",
    ))
    panels.append(kb.xy(
        "runs_time", "History of whole runs: machine time (seconds)", (24, y, 24, 12),
        VIEW_STATS, "bar_stacked",
        {
            **time,
            "build": stat("Build", "median", "build_time"),
            "exec": stat("Execution", "median", "execution_time"),
        },
        x="time", metrics=["build", "exec"],
    ))
    y += 12

    panels.append(kb.markdown(
        "status_legend", "Legend: status, pass rate and time", (0, y, 22, 20),
        STATUS_LEGEND))
    panels.append(kb.markdown(
        "insight_legend", "Legend: insights", (22, y, 26, 20), INSIGHT_LEGEND))

    ids = [panel["panelIndex"] for panel in panels]
    assert len(ids) == len(set(ids)), "two panels have the same id"
    return panels


# ---------------------------------------------------------------------------
# Saved objects
# ---------------------------------------------------------------------------

def build_objects(suites_pattern, stats_pattern):
    """Return the saved objects, referenced objects before their users."""
    # Show the address of a workflow run or of the source of a test as a
    # link.  A Lens table of Kibana 8.5 ignores the URL and label templates
    # of the format, so a shorter text cannot be made the link.
    formats = {"run_url": {"id": "url"}, "path_url": {"id": "url"}}
    views = [
        kb.data_view(VIEW_CURRENT, "Zephyr twister results (latest run)",
                     suites_pattern, formats=formats),
        kb.data_view(VIEW_HISTORY, "Zephyr twister results (run history)",
                     suites_pattern, "@timestamp", formats),
        kb.data_view(VIEW_STATS, "Zephyr twister results (run statistics)",
                     stats_pattern, "@timestamp", formats),
    ]

    dashboard = kb.dashboard(
        DASHBOARD_ID, "Zephyr Twister Results",
        (
            "Results of the twister runs on the main branch, uploaded by "
            "scripts/twister_summary.py.  Generated by "
            "scripts/kibana_twister_dashboard.py: change it there, an "
            "import replaces edits made in Kibana."
        ),
        _panels(),
        kb.controls(VIEW_CURRENT, [
            ("arch", "Architecture"), ("platform", "Platform"),
            ("toolchain", "Toolchain"), ("area", "Test area"),
            ("status", "Status"), ("insights", "Insight"),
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
        "--suites-pattern", default="zephyr-twister-suites-*", metavar="PATTERN",
        help="Index pattern of the suites index (default: zephyr-twister-suites-*).",
    )
    parser.add_argument(
        "--stats-pattern", default="zephyr-twister-stats-*", metavar="PATTERN",
        help="Index pattern of the stats index (default: zephyr-twister-stats-*).",
    )
    kb.add_arguments(parser)
    args = parser.parse_args()

    objects = build_objects(args.suites_pattern, args.stats_pattern)
    kb.write_or_import(parser, args, objects, DASHBOARD_ID)


if __name__ == "__main__":
    main()
