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

## Proposed workspace search

This is a design for a separate, opt-in developer service. The existing
checkout tool still has its original scope. Changing the watcher root alone
would leave both readers pointing at the checkout database. The current five
extensions, fixed character windows and event-only updates would also miss
content. A running watcher proves neither coverage nor query correctness.

### Give each path a disposition

Keep a single private, per-user catalog outside watched trees. Use SQLite in
WAL mode for paths, revisions, jobs, symbols and FTS5. Keep vector segments
separate and rebuildable. The CLI, keyboard search and local stdio MCP reader
share the same catalog identity and query implementation. Readers open an
existing catalog read-only and report missing state explicitly.

* Record volume, root, worktree, relative path and stable file identity.
  Preserve distinct aliases, path spelling and branch context. Include new
  projects, untracked files and ignored paths in discovery. Do not follow
  symlinks or cross mounts by default. Mark gaps when directories cannot be
  listed. Unknown descendants cannot be counted as covered.
* Permit source, tests, notes and screened text for exact and semantic search.
  Split by symbols or headings, retaining line offsets. Fall back to bounded
  token windows. Extract large files in restartable ranges. Expose partial
  coverage until every range is committed.
* Offer names for generated files, dependencies, ignored material, binaries
  and unsupported formats where policy allows. Enable safe extractors and
  content indexing per scope. Use page or cell references for documents.
  Never execute project code during extraction.
* Restrict secrets, private histories and denied paths before writing any
  content, snippets or embeddings. Give restricted entries opaque identifiers
  and reason codes. Apply both path and content rules. Restrict on uncertainty.
  Enforce policy on every read. Keep protected scopes out of remote clients,
  telemetry and logs. Store no raw query history by default.

### Make updates recoverable

1. Begin recording filesystem events before the initial walk. Commit dirty
   paths or subtrees and the event cursor together. Replay events since the
   start of the walk. Coalesce repeated saves by path with a maximum delay.
   A dropped event stream, invalid cursor, wake or branch switch triggers
   reconciliation. Periodically walk all roots in slices even without events.
2. Claim a generation with a time-limited lease. Open relative to a trusted
   directory without following links. Check identity and metadata before and
   after reading. Invalidate earlier generations on change. Publish lexical
   data first, then schedule only missing embeddings. Retry transient failures
   with backoff. Surface persistent failures for repair.
3. Key vector reuse by privacy scope, exact encoder input digest, extraction
   and chunking revisions, model and tokenizer digests, prompt, pooling,
   normalization, quantization and dimensions. Map identical chunks to all
   allowed occurrences. Reject late completions with a generation comparison.
   Publish durable segments before committing their catalog references.
4. Tombstone deletes and policy exclusions immediately. Validate paths and
   live evidence before returning results. Suppress changed hits and schedule
   repair. Retire vector references and compact unreachable segments. An
   unreadable subtree or offline volume hides hits and prevents deletion by
   absence until a complete scan succeeds.

### Keep search usable under load

Always support paths, exact strings and identifiers without loading a model.
Combine lexical and semantic ranks, boost exact definitions and collapse
duplicates with expandable locations. Use an independent semantic candidate
set so a paraphrase can match even with zero shared words. Bound memory with
disk-backed partitions and a small change buffer. Test approximate retrieval
against exhaustive search on a sample.

Use one low-priority embedding worker with bounded inputs. Yield to searches
and edits, reserve progress for older jobs and pause bulk work on battery,
thermal or memory pressure, growing swap or low disk. Keep a durable backlog.
Report the oldest pending age, coverage by mode, failures, last complete
scan, model revision and pause reason. Preserve a manual pause across restarts.

Offer keyboard navigation, plain text and structured results. Each hit carries
the worktree, absolute path, location, match mode, revision and validated
excerpt. Announce stale or unavailable modes in text. Restrict agents to
explicitly allowed roots and treat returned content as untrusted.

### Decide whether to adopt

Start with a small disposable corpus. Compare lexical search alone with
hybrid retrieval using compact local encoders. Use identical held-out
queries, labeled relevant locations, and measured resource ceilings. Include
literal errors, identifiers, concepts, cross-project lookups and empty results.
Test save bursts, missed events, moves, deletion, policy changes, disk limits
and termination during writes. Require no stale or restricted hits, provable
catch-up, and an improvement in ranked results within budget.

Roll out by root. Build model changes in a new generation, validate coverage
and retrieval, then atomically switch the reader pointer. Keep the previous
generation for rollback under current policy and freshness checks. Preserve
the checkout reader and its data throughout the pilot.
