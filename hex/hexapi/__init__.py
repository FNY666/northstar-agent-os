"""Hex workbench API package.

  store      -- durable SQLite state for cases, walkthrough answers, jobs
                and the append-only activity feed
  registry   -- the server-side tool registry (validated, bounded, no
                browser-supplied shell strings)
  worker     -- the job worker: claims, runs, records receipts
  api        -- the HTTP routes
  walkthrough-- the walkthrough item catalog

The rule that governs all of it: the API is the authority for durable
state; the browser is a cache and a working view.  A checkbox, a task
file, a screenshot or a 200 response is never proof that an analysis
completed.
"""

__all__ = ["store", "registry", "worker", "api", "walkthrough"]
