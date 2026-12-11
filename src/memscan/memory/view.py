"""One JSON-ready picture of a store, shared by `memscan status`, `list --format json` and the console."""

from __future__ import annotations

import hashlib
from typing import Any

from .. import __version__
from ..models import Finding
from ..textutil import visible
from . import entry as entry_mod
from . import health, render
from .entry import MAX_BODY, Entry, inline, shown, today
from .policy import health_items
from .store import Store, StoreError

_WHOLE = MAX_BODY * 12  # room for a whole body after invisible characters are spelled out


def finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "rule_id": f.rule.id,
        "rule": f.rule.name,
        "severity": f.severity.label,
        "line": f.line,
        "message": visible(f.message, 600),
        "snippet": f.snippet,
    }


def revision(e: Entry) -> str:
    """Identifies exactly what a reviewer was shown: a hash of the entry as it is on disk. The console sends
    it back with every decision, so approving acts on the text that was on screen and nothing newer."""
    return hashlib.sha256(entry_mod.dump(e).encode("utf-8", "replace")).hexdigest()[:16]


def displays_as_written(e: Entry) -> bool:
    """False if showing the text changes it: it holds a secret that is redacted, or invisible characters."""
    return shown(e.body, _WHOLE) == e.body


def entry_dict(e: Entry, *, exact: bool = False) -> dict[str, Any]:
    """An entry as JSON. Every value is made safe to display (secrets redacted, invisible characters spelled
    out, single-line fields kept to one line) unless `exact` is set, which `export` uses to reproduce
    approved memory faithfully."""

    def one(value: str, limit: int = 300) -> str:
        return value if exact else inline(value, limit)

    return {
        "id": one(e.id, 80),
        "state": e.state,
        "path": one(e.rel),
        "title": e.title,
        "body": e.body if exact else shown(e.body, _WHOLE),
        "type": one(e.type, 20),
        "created": one(e.created, 20),
        "author": one(e.author),
        "source": one(e.source),
        "session": one(e.session),
        "origin": one(e.origin),
        "evidence": one(e.evidence),
        "paths": [one(p) for p in e.paths],
        "agents": [one(a, 20) for a in e.agents],
        "tags": [one(t, 40) for t in e.tags],
        "expires": one(e.expires, 20),
        "expired": e.expired(today()),
        "supersedes": [one(s, 80) for s in e.supersedes],
        "approved_by": one(e.approved_by),
        "approved": one(e.approved, 20),
        "problems": [inline(p.message, 300) for p in e.problems],
        "rev": revision(e),
        "editable": displays_as_written(e),
    }


def sync_state(store: Store) -> dict[str, Any]:
    try:
        changes = [c for c in render.status(store) if c.action != "ok"]
    except StoreError as e:
        return {"in_sync": False, "changes": [], "error": inline(str(e), 400)}
    return {
        "in_sync": not changes,
        "changes": [
            {"path": inline(c.path), "action": c.action, "agent": c.agent, "detail": c.detail} for c in changes
        ],
        "error": "",
    }


def health_report(store: Store) -> health.Report:
    active = store.renderable()
    where = {id(e): e.rel for e in active}
    report = health.audit(health_items(active, where), root=store.root, today=today().isoformat())
    for e in active:
        report.security += len(store.blocking(store.findings_for(e)))
    return report


def state(store: Store) -> dict[str, Any]:
    """Everything a reviewer looks at, in one object."""
    active = store.renderable()
    in_effect = {id(e) for e in active}
    where = {id(e): e.rel for e in (*active, *store.inbox)}
    related = health.related(health_items(active, where), health_items(store.inbox, where))
    inbox = []
    for e in store.inbox:
        found = store.findings_for(e)
        item = entry_dict(e)
        item["findings"] = [finding_dict(f) for f in found]
        item["blocked"] = bool(store.blocking(found))
        item["related"] = [
            {"kind": kind, "id": inline(o.id, 80), "text": inline(o.text, 200)} for kind, o in related[e.id][:5]
        ]
        inbox.append(item)

    def settled(e: Entry) -> dict[str, Any]:
        item = entry_dict(e)
        item["active"] = id(e) in in_effect  # False: in entries/ or shared/, but not written to agents
        return item

    outputs = render.plan(store)
    totals = render.budgets(store, outputs)
    agents = [
        {
            "id": agent,
            "name": render.AGENT_NAMES[agent],
            "note": render.AGENT_NOTES.get(agent, ""),
            "also_reads": [render.AGENT_NAMES[other] for other, _ in render.carriers(agent, store)],
            "tokens": totals.get(agent, 0),
            "outputs": [
                {
                    "path": inline(o.path),
                    "kind": o.kind,
                    "scope": [inline(g) for g in o.scope],
                    "tokens": o.tokens,
                    "text": shown(o.text, 400_000),
                }
                for o in outputs
                if o.agent == agent
            ],
        }
        for agent in store.settings.agents
    ]
    settings = store.settings
    return {
        "version": __version__,
        "repository": inline(store.root.name, 120),
        "me": store.me,
        "today": today().isoformat(),
        "settings": {
            "agents": list(settings.agents),
            "budget": settings.budget,
            "second_reviewer": settings.second_reviewer,
            "block_on": settings.block_on.label if settings.block_on is not None else "never",
            "expire_after_days": settings.expire_after,
        },
        "inbox": inbox,
        "approved": [settled(e) for e in store.approved],
        "shared": [settled(e) for e in store.shared],
        "sync": sync_state(store),
        "agents": agents,
        "health": health_report(store).as_dict(),
        "decisions": store.decisions()[-100:][::-1],
        "warnings": [inline(w, 300) for w in store.warnings]
        + [inline(f"{rel} {message}", 300) for rel, message in store.problems],
    }
