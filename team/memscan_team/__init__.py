"""memscan Team: one inbox, one set of approval rules and one audit log for agent memory across repositories.

A small self-hosted server (Python standard library and SQLite). It never has write access to a repository:
repositories push snapshots from CI and pull decisions back, so git stays the source of truth.
"""

__version__ = "0.4.1"
