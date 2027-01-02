# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
"""Helpers shared by the scripts that generate Kibana dashboards.

A dashboard script builds its panels from the functions below, wraps them
in saved objects and hands them to :func:`write_or_import`.  The objects
have fixed ids, so importing again replaces them: a dashboard is changed
in its script and imported again instead of being edited in Kibana.

Written for Kibana 8.5; newer versions migrate the objects on import.
"""

import json
import os
import sys

KIBANA_VERSION = "8.5.3"

LAYER = "layer"


# ---------------------------------------------------------------------------
# Lens columns
# ---------------------------------------------------------------------------

def count(label, kql=None):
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


def stat(label, operation, field, kql=None, decimals=0, **params):
    """A metric such as the sum, average or median of a numeric field.

    Only the documents matching *kql* are counted, if it is given.  *params*
    are the parameters of the operation, ``percentile=95`` for instance.
    """
    col = {
        "label": label, "customLabel": True, "dataType": "number",
        "operationType": operation, "sourceField": field,
        "isBucketed": False, "scale": "ratio",
        "params": {
            **params,
            "format": {"id": "number", "params": {"decimals": decimals}},
        },
    }
    if kql:
        col["filter"] = {"query": kql, "language": "kuery"}
    return col


def unique(label, field, kql=None):
    """Number of different values of *field*."""
    col = {
        "label": label, "customLabel": True, "dataType": "number",
        "operationType": "unique_count", "sourceField": field,
        "isBucketed": False, "scale": "ratio",
        "params": {"emptyAsNull": False},
    }
    if kql:
        col["filter"] = {"query": kql, "language": "kuery"}
    return col


def last(label, field, arrays=False):
    """The value of *field* in the newest document of a bucket."""
    return {
        "label": label, "customLabel": True, "dataType": "string",
        "operationType": "last_value", "sourceField": field,
        "isBucketed": False, "scale": "ordinal",
        "filter": {"query": f"{field}: *", "language": "kuery"},
        "params": {"sortField": "@timestamp", "showArrayValues": arrays},
    }


def terms(label, field, size, order_by=None, other=False, ascending=False):
    """The *size* top values of *field*.

    They are ordered by the metric column *order_by*, or by their own value
    if that is None.
    """
    if order_by:
        order = {"type": "column", "columnId": order_by}
    else:
        order = {"type": "alphabetical"}
    return {
        "label": label, "customLabel": True, "dataType": "string",
        "operationType": "terms", "sourceField": field,
        "isBucketed": True, "scale": "ordinal",
        "params": {
            "size": size,
            "orderBy": order,
            "orderDirection": "asc" if ascending else "desc",
            "otherBucket": other, "missingBucket": False,
            "parentFormat": {"id": "terms"},
        },
    }


def date_histogram(label, interval):
    return {
        "label": label, "customLabel": True, "dataType": "date",
        "operationType": "date_histogram", "sourceField": "@timestamp",
        "isBucketed": True, "scale": "interval",
        "params": {
            "interval": interval, "includeEmptyRows": True,
            "dropPartials": False,
        },
    }


def filters(label, buckets):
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

def lens(panel_id, title, grid, view, vis_type, visualization, columns,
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


def tile(panel_id, title, grid, view, column, query=""):
    """A single number.  Thousands are abbreviated: 25.9K for 25,899."""
    return lens(
        panel_id, title, grid, view, "lnsMetric",
        {"layerId": LAYER, "layerType": "data", "metricAccessor": "value"},
        {"value": column}, query=query,
    )


def number(panel_id, title, grid, view, column, query=""):
    """A single number, written out in the format of its column.

    It is labelled with the label of the column, so the panel has no title.
    """
    panel = lens(
        panel_id, title, grid, view, "lnsLegacyMetric",
        {
            "layerId": LAYER, "layerType": "data", "accessor": "value",
            "size": "l", "titlePosition": "top", "textAlign": "center",
        },
        {"value": column}, query=query,
    )
    panel["embeddableConfig"]["hidePanelTitles"] = True
    return panel


def table(panel_id, title, grid, view, columns, sort_by, widths=None,
          rows=10, query="", ascending=False):
    """A table sorted by one of its columns."""
    widths = widths or {}
    return lens(
        panel_id, title, grid, view, "lnsDatatable",
        {
            "layerId": LAYER, "layerType": "data",
            "columns": [
                {"columnId": c, **({"width": widths[c]} if c in widths else {})}
                for c in columns
            ],
            "sorting": {
                "columnId": sort_by,
                "direction": "asc" if ascending else "desc",
            },
            "rowHeight": "single", "rowHeightLines": 1,
            "paging": {"size": rows, "enabled": True},
        },
        columns, query=query,
    )


def xy(panel_id, title, grid, view, series_type, columns, x, metrics,
       split=None, query="", colors=None, fitting="None"):
    """A bar, line or area chart.

    *colors* maps metric columns to the colour of their series.  *fitting*
    says how a line crosses the buckets without a value: "None" leaves a
    gap, "Linear" connects its neighbours.
    """
    layer = {
        "layerId": LAYER, "layerType": "data", "seriesType": series_type,
        "xAccessor": x, "accessors": metrics,
    }
    if split:
        layer["splitAccessor"] = split
    if colors:
        layer["yConfig"] = [
            {"forAccessor": column, "color": color}
            for column, color in colors.items()
        ]
    return lens(
        panel_id, title, grid, view, "lnsXY",
        {
            "legend": {"isVisible": True, "position": "right"},
            "valueLabels": "hide", "fittingFunction": fitting,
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


def markdown(panel_id, title, grid, text):
    """A panel of Markdown text."""
    x, y, w, h = grid
    return {
        "version": KIBANA_VERSION, "type": "visualization",
        "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
        "panelIndex": panel_id,
        "embeddableConfig": {
            "savedVis": {
                "id": "", "title": title, "description": "",
                "type": "markdown",
                "params": {
                    "fontSize": 12, "openLinksInNewTab": True,
                    "markdown": text,
                },
                "uiState": {},
                "data": {"aggs": [], "searchSource": {
                    "query": {"query": "", "language": "kuery"},
                    "filter": [],
                }},
            },
            "enhancements": {},
        },
        "title": title,
    }


# ---------------------------------------------------------------------------
# Saved objects
# ---------------------------------------------------------------------------

def saved_object(obj_type, obj_id, version, attributes, references=()):
    return {
        "type": obj_type, "id": obj_id,
        "attributes": attributes, "references": list(references),
        "migrationVersion": {obj_type: version},
        "coreMigrationVersion": KIBANA_VERSION,
    }


def data_view(view_id, name, pattern, time_field=None, formats=None):
    attributes = {"title": pattern, "name": name}
    if time_field:
        attributes["timeFieldName"] = time_field
    if formats:
        attributes["fieldFormatMap"] = json.dumps(formats)
    return saved_object("index-pattern", view_id, "8.0.0", attributes)


def controls(view, fields):
    """Drop-down filters above the dashboard, for ``(field, title)`` pairs.

    Returns the control group and its references, for :func:`dashboard`.
    """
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
            "type": "index-pattern", "id": view,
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


def dashboard(dashboard_id, title, description, panels, control_group,
              time_from="now-90d"):
    """The dashboard object.  *control_group* is what :func:`controls` returns."""
    group, references = control_group
    # Kibana keeps the references of the panels on the dashboard as well,
    # prefixed with the id of the panel.
    for panel in panels:
        panel_id = panel["panelIndex"]
        attributes = panel["embeddableConfig"].get("attributes", {})
        for ref in attributes.get("references", ()):
            references.append({**ref, "name": f"{panel_id}:{ref['name']}"})

    return saved_object(
        "dashboard", dashboard_id, "8.5.0",
        {
            "title": title,
            "description": description,
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({
                "useMargins": True, "syncColors": True,
                "syncTooltips": False, "hidePanelTitles": False,
            }),
            "controlGroupInput": group,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                "query": {"query": "", "language": "kuery"}, "filter": [],
            })},
            "timeRestore": True, "timeFrom": time_from, "timeTo": "now",
            "refreshInterval": {"pause": True, "value": 0},
            "version": 1,
        },
        references,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def add_arguments(parser):
    """Add the options that say where the saved objects go."""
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


def _import(ndjson, kibana, space, key, dashboard_id):
    import requests

    base = kibana.rstrip("/")
    if space and space != "default":
        base += f"/s/{space}"
    resp = requests.post(
        f"{base}/api/saved_objects/_import",
        params={"overwrite": "true"},
        headers={"Authorization": f"ApiKey {key}", "kbn-xsrf": "true"},
        files={"file": (f"{dashboard_id}.ndjson", ndjson, "application/ndjson")},
        timeout=60,
    )
    resp.raise_for_status()
    result = resp.json()
    if not result.get("success"):
        sys.exit(f"Import failed: {json.dumps(result.get('errors'), indent=2)}")
    print(f"Imported {result.get('successCount')} objects: "
          f"{base}/app/dashboards#/view/{dashboard_id}")


def write_or_import(parser, args, objects, dashboard_id):
    """Write *objects* to a file and/or import them, as *args* asks.

    *objects* lists referenced objects before their users.
    """
    if not args.output and not args.do_import:
        parser.error("nothing to do: pass --output and/or --import")

    ndjson = "".join(json.dumps(obj) + "\n" for obj in objects)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(ndjson)
        print(f"Saved objects written to {args.output}")

    if args.do_import:
        key = os.environ.get("ELASTICSEARCH_KEY")
        if not key:
            sys.exit("ELASTICSEARCH_KEY is not set in the environment.")
        _import(ndjson, args.kibana, args.space, key, dashboard_id)
