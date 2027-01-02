# SPDX-FileCopyrightText: Copyright The Zephyr Project Contributors
# SPDX-License-Identifier: Apache-2.0
"""Helpers shared by the dashboard scripts that upload to Elasticsearch.

The server and the API key come from the environment, like in the Zephyr
CI scripts:

    ELASTICSEARCH_SERVER   e.g. https://elasticsearch.zephyrproject.io:443
    ELASTICSEARCH_KEY      API key allowed to write to the target indices
"""

import os

from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk


def connect():
    """Return a client for the server named in the environment."""
    try:
        server = os.environ["ELASTICSEARCH_SERVER"]
        key = os.environ["ELASTICSEARCH_KEY"]
    except KeyError as exc:
        raise RuntimeError(f"{exc.args[0]} is not set in the environment") from None
    if not server or not key:
        raise RuntimeError("ELASTICSEARCH_SERVER or ELASTICSEARCH_KEY is empty")
    return Elasticsearch([server], api_key=key, request_timeout=60)


def ensure_index(es, index, properties):
    """Create *index* with the given field mappings unless it exists."""
    if not es.indices.exists(index=index):
        es.indices.create(index=index, mappings={"properties": properties})


def bulk_index(es, index, docs):
    """Index *docs*, an iterable of ``(doc_id, source)`` pairs.

    A document whose id already exists is replaced.  The index is refreshed
    so that a query that follows sees the new documents.  Returns the number
    of documents written.
    """
    actions = (
        {"_index": index, "_id": doc_id, "_source": source}
        for doc_id, source in docs
    )
    written, _ = bulk(es, actions, refresh=True)
    return written
