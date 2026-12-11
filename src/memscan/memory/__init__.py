"""Reviewed, git-native memory for coding agents.

A store is a `.memory/` directory in a repository:

    .memory/entries/   approved memories; `memscan sync` writes these into every agent's own files
    .memory/inbox/     proposals from agents and people; nothing here reaches an agent
    .memory/shared/    memories pinned from other repositories (see `memscan pull`)
    .memory/decisions.log   who approved, rejected or retired what, and when
"""
