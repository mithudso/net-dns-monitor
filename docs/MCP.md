# Developer semantic search

The optional developer index is separate from the menu bar app. It stores chunks
in `<checkout>/.chroma_db`, in collection `codebase_index`. The indexer uses the
local Ollama endpoint `http://localhost:11434/api/embeddings` with model
`nomic-embed-text`. Installing the application does not install these tools.

`scripts/semantic_indexer.py` indexes supported source/documentation files and
can index or remove one path. `scripts/watch_and_index.py` watches source changes
and invokes the indexer for each event. `scripts/install_indexer_daemon.sh` writes
and starts a per-user LaunchAgent; running it changes persistent host state.
Developer dependencies are pinned separately in `requirements-index.txt`,
including the `ollama` client that Chroma's Ollama embedding function imports
when a collection is opened.

The installer does not re-enable a label that launchd holds disabled. If
`launchctl bootstrap` ends with `Bootstrap failed: 5: Input/output error`, check
`launchctl print-disabled gui/$(id -u)` for `com.local.semantic_indexer`. A
disabled label means someone paused the watcher on purpose; only on the owner's
request run `launchctl enable gui/$(id -u)/com.local.semantic_indexer` and then
the installer again. The watcher indexes changes from the moment it starts and
does not catch up: after a pause, run
`scripts/semantic_indexer.py --root <checkout> --reconcile <checkout>` first.
Reconcile leaves chunks whose source the current rules exclude, so an index
built by an older indexer can still hold them.

`scripts/mcp_server.py` exposes one stdio MCP tool:

| Tool | Arguments | Result |
|---|---|---|
| `search_codebase` | `query: str`, `n_results: int = 3` (capped at 20) | Matching source chunks and their file paths, or an unavailable-index error. |

`python3 scripts/mcp_server.py --self-test` builds the server, checks that it
registers exactly that tool and exits 0, or exits 1 naming the mismatch. It does
not serve, open the index or contact Ollama, so it is safe while indexing is
paused. It still needs `fastmcp` from `requirements-index.txt`.

`scripts/query_index.py` is the shell counterpart. Both query paths generate an
embedding; they are not purely static reads. The server does not provide remote
HTTP authentication because its transport is local stdio. Configure access in
the MCP client that starts it.

If indexing or Ollama is paused, preserve that state. Use
`docs/high_signal_file_index.json`, `docs/llms/llms-filemap.txt`, and direct source
reads. Do not create an index, start Ollama, run a query, or install a watcher to
complete a documentation or code review.

`scripts/check_docs.py` verifies static retrieval paths without importing Chroma
or contacting Ollama. `scripts/generate_static_dossier.py` regenerates the
explicitly partial static dossier. These are safe alternatives for CI.

## Dependency review — 2026-11-12

`requirements-index.txt` now pins FastMCP 4.1.8. A disposable Python 3.13
environment passed the registration-only self-test with exactly one tool and
zero collection opens. The test did not query Chroma, contact Ollama, run a
model, or change the existing developer environment.

The earlier FastMCP 4.0.10 pin falls within upstream advisories for
[authorization after transforms](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-7xgj-8392-5q4r)
and [OAuth issuer binding](https://github.com/PrefectHQ/fastmcp/security/advisories/GHSA-vqqp-x5qm-5qp4).
This server uses neither mechanism; the version update removes the affected
declared version without claiming that either exploit was demonstrated here.

Chroma 1.5.9 remains the current declared version. Its PyPI advisory metadata
still lists unresolved server, authorization and remote-model risks, including
the [upstream remote-code report](https://github.com/chroma-core/chroma/issues/6717).
This repository opens an embedded `PersistentClient` with an explicit Ollama
embedding function; it does not expose a Chroma HTTP server. That describes the
implemented boundary, not a certification that the dependency is safe. Recheck
upstream advisories before deliberately enabling the optional tools. Keep
existing indexes and paused services unchanged during static maintenance.

The watcher batches from the first pending event with one timer and serial
execution, so ongoing saves cannot postpone all work indefinitely. Directory
move/deletion events reconcile eligible descendants. An explicit watcher root
is passed through the indexer CLI and selects that root's own .chroma_db;
default calls remain anchored to this checkout. Root-specific source keys,
locks and collection selection must stay aligned. Synthetic tests use fake
collections and embedding factories; they do not validate a live index.
