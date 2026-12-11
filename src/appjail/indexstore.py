# SPDX-FileCopyrightText: 2026 Alberto P
# SPDX-License-Identifier: MPL-2.0

"""The local index: the registered sources and, for each, the current and the previous catalog.

Layout under `~/.local/share/appjail/index/`:
    sources.json          the sources added with `index add` (the built-in `appjail-db` is implicit)
    <name>/<sha256>.json  the catalogs, each named after the sha256 of its text: the current and the previous one
    <name>/state.json     which catalog is current and which is previous, with the revision, the update time (and, for
                          appjail-db, the commit) of each
state.json is the one commit point of a source: a catalog is written before the state names it and removed only after
the state stops naming it, so an interrupted change leaves the source as it was or as it became, never in between, and
a rollback is one write of the state. Every change runs under store.index_lock(); reading needs no lock.
Only the current and the previous catalog are kept. The index only feeds `search`; installed apps never depend on it.
"""

import hashlib
import json
import os
import re
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime

from . import catalog, manifest, store
from .catalog import IndexProblem
from .github import COMMIT_RE

BUILTIN = "appjail-db"
BUILTIN_REPO = "alberto743/appjail-db"  # GitHub owner/repo of the reference catalog
CATALOG_FILE = "catalog.json"
ENTRY_FIELDS = ("sha256", "revision", "updated")
OPTIONAL_FIELDS = ("commit",)  # the appjail-db commit a catalog was fetched at
SOURCE_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,31}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
EXTRA_KINDS = ("url", "file")  # what `index add` registers; `repo` is the built-in
LEGACY = ("current", "previous")  # an older appjail kept <name>/current.json and previous.json, moved on the next change
ANY = object()  # install(expect=ANY): whatever is current


@dataclass(frozen=True)
class Source:
    name: str
    kind: str  # repo | url | file
    location: str = ""  # the GitHub owner/repo, the URL, or the resolved path of the file (update re-reads it)


@dataclass(frozen=True)
class Diff:
    added: tuple
    removed: tuple
    owner_changed: tuple  # (name, old source, new source) where the kind, host or owner differs
    source_changed: tuple


def base():
    return store.data_dir() / "index"


def _write(path, text):
    store.make_private(path.parent)
    store.atomic_write(path, text, 0o600)


def check_name(name):
    """A source name: also a directory next to sources.json, so it may not end in .json."""
    if not SOURCE_RE.fullmatch(name or "!") or name.endswith(".json"):
        raise IndexProblem(f"a source name is 1-32 characters of {SOURCE_RE.pattern}, not ending in .json: {name!r}")
    return name


# -- registered sources ---------------------------------------------------------------------------


def _registry():
    """The saved entries of sources.json as they are, valid or not ({} when there is none). IndexProblem when the
    file cannot be read or holds no registry at all."""
    try:
        data = json.loads((base() / "sources.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise IndexProblem(f"cannot read the registered index sources: {e}") from e
    raw = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(raw, dict):
        raise IndexProblem("the registered index sources are malformed")
    return raw


def _entry_problem(name, spec):
    if name == BUILTIN:
        return (f"a source was added as '{BUILTIN}' before that became the built-in's name; it is skipped until "
                "`appjail index update` renames it")
    if (not SOURCE_RE.fullmatch(name) or name.endswith(".json") or not isinstance(spec, dict)
            or spec.get("kind") not in EXTRA_KINDS or not isinstance(spec.get("location"), str)):
        return f"the registered index source {name!r} is malformed and is skipped (`appjail index remove` drops it)"
    return None


def sources():
    """Every usable source, the built-in `appjail-db` first, then the added ones by name. A malformed entry is skipped
    and disables only itself; a registry that cannot be read leaves the built-in. problems() says what was skipped."""
    found = {BUILTIN: Source(BUILTIN, "repo", BUILTIN_REPO)}
    try:
        raw = _registry()
    except IndexProblem:
        return found
    for name in sorted(raw):
        if _entry_problem(name, raw[name]) is None:
            found[name] = Source(name, raw[name]["kind"], raw[name]["location"])
    return found


def problems():
    """What sources() skipped, one sentence each."""
    try:
        raw = _registry()
    except IndexProblem as e:
        return [f"{e}; only the built-in source is used, and no source can be added or removed until it is fixed"]
    return [p for name in sorted(raw) if (p := _entry_problem(name, raw[name]))]


def registered():
    """The names saved in sources.json, malformed entries included (what `index remove` can drop)."""
    try:
        return set(_registry())
    except IndexProblem:
        return set()


def get(name):
    try:
        return sources()[name]
    except KeyError:
        raise IndexProblem(f"unknown index source '{name}' (see `appjail index status`)") from None


def _save_registry(raw):
    _write(base() / "sources.json", json.dumps({"sources": raw}, indent=1, sort_keys=True) + "\n")


def _register(source):
    raw = _registry()  # strict: an unreadable registry is never overwritten
    check_name(source.name)
    if source.name == BUILTIN or source.name in raw:
        raise IndexProblem(f"index source '{source.name}' already exists")
    raw[source.name] = {"kind": source.kind, "location": source.location}
    _save_registry(raw)


def _unregister(name):
    if name == BUILTIN:
        raise IndexProblem("the built-in source cannot be removed")
    raw = _registry()
    if name not in raw:
        raise IndexProblem(f"unknown index source '{name}'")
    del raw[name]  # a malformed entry included: removing it is how it is fixed
    _save_registry(raw)
    try:
        check_name(name)
    except IndexProblem:
        return  # a malformed name ("../apps") never had a directory of its own: nothing to delete outside the index
    shutil.rmtree(base() / name, ignore_errors=True)


def register(source):
    with store.index_lock():
        _register(source)


def unregister(name):
    with store.index_lock():
        _unregister(name)


def add_source(source, text, now=None):
    """Register a new source together with its first catalog: both, or neither."""
    with store.index_lock():
        _register(source)
        try:
            _install(source.name, text, now)
        except BaseException:
            _unregister(source.name)
            raise


def _migrate_registry():
    """Rename a source an appjail before 0.3 let you add as 'appjail-db', with its catalogs, so the built-in can have
    the name. Returns what was done, one sentence each. Call it under index_lock()."""
    try:
        raw = _registry()
    except IndexProblem:
        return []
    if BUILTIN not in raw:
        return []
    n, new = 1, f"{BUILTIN}-old"
    while new in raw or (base() / new).exists():
        n += 1
        new = f"{BUILTIN}-old-{n}"
    raw[new] = raw.pop(BUILTIN)
    old_dir = base() / BUILTIN
    try:
        cur = _state(BUILTIN)["current"]
    except IndexProblem:
        cur = None
    if old_dir.is_dir() and not (cur and cur.get("commit")):  # the built-in records a commit; this is the old source's
        os.replace(old_dir, base() / new)
    _save_registry(raw)
    return [f"the index source you added as '{BUILTIN}' is now '{new}': '{BUILTIN}' is the built-in source's name"]


# -- snapshots ------------------------------------------------------------------------------------


def _state(name):
    try:
        data = json.loads((base() / name / "state.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"current": None, "previous": None}
    except (OSError, ValueError) as e:
        raise IndexProblem(f"cannot read the state of index source '{name}': {e}") from e
    ok = isinstance(data, dict) and all(
        data.get(k) is None or (isinstance(data.get(k), dict)
                                and all(isinstance(data[k].get(f), str) for f in ENTRY_FIELDS)
                                and SHA_RE.fullmatch(data[k]["sha256"])
                                and all(isinstance(data[k].get(f, ""), str) for f in OPTIONAL_FIELDS)
                                and (not data[k].get("commit") or COMMIT_RE.fullmatch(data[k]["commit"])))
        for k in ("current", "previous"))
    if not ok:
        raise IndexProblem(f"the state of index source '{name}' is malformed")
    return {"current": data.get("current"), "previous": data.get("previous")}


def current(name):
    """{"sha256", "revision", "updated"[, "commit"]} of the current catalog, or None when the source has none yet."""
    return _state(name)["current"]


def previous(name):
    return _state(name)["previous"]


def _path(name, entry):
    return base() / name / f"{entry['sha256']}.json"


def load(name, which="current"):
    """The Catalog of a source (current or previous), or None when it has none."""
    for _ in range(2):  # a change between reading the state and the file: read the state again
        entry = _state(name)[which]
        if entry is None:
            return None
        # then an older appjail's layout, until the next change moves it: only a file whose content the state names
        # (an interrupted older install left an uncommitted current.json)
        legacy = [base() / name / f"{w}.json" for w in LEGACY]
        for path in (_path(name, entry), *legacy):
            try:
                text = path.read_text(encoding="utf-8")
            except FileNotFoundError:
                continue
            except OSError as e:
                raise IndexProblem(f"cannot read {path}: {e}") from e
            if path in legacy and hashlib.sha256(text.encode("utf-8")).hexdigest() != entry["sha256"]:
                continue
            return catalog.parse(text)
    raise IndexProblem(f"the {which} catalog of index source '{name}' is missing; "
                       f"`appjail index update {name}` fetches it again")


def loaded():
    """[(source, Catalog)] for every source that has a current catalog."""
    out = []
    for source in sources().values():
        try:
            cat = load(source.name)
        except IndexProblem as e:
            raise IndexProblem(f"index source '{source.name}': {e}") from e
        if cat is not None:
            out.append((source, cat))
    return out


def _write_state(directory, current, previous):
    _write(directory / "state.json", json.dumps({"current": current, "previous": previous}, indent=1) + "\n")


def _prune(name, state):
    """Remove the catalogs the state no longer names, after it was written."""
    keep = {f"{e['sha256']}.json" for e in state.values() if e}
    for path in (base() / name).glob("*.json"):
        if SHA_RE.fullmatch(path.stem) and path.name not in keep:
            path.unlink(missing_ok=True)


def _migrate_layout(name):
    """Move an older appjail's current.json and previous.json to the files named after their hash. Each is kept only
    if the state names its content: an older appjail interrupted between its writes left files the state does not
    describe, and the state is what was committed. Call it under index_lock()."""
    directory = base() / name
    legacy = [directory / f"{which}.json" for which in LEGACY]
    if not any(p.is_file() for p in legacy):
        return
    state = _state(name)
    texts = {}
    for path in legacy:
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            continue
        except (OSError, UnicodeDecodeError) as e:
            raise IndexProblem(f"cannot read {path}: {e}") from e
        texts[hashlib.sha256(text.encode("utf-8")).hexdigest()] = text
    fixed = {}
    for which, entry in state.items():
        if entry and entry["sha256"] in texts:
            if not _path(name, entry).is_file():
                _write(_path(name, entry), texts[entry["sha256"]])
            fixed[which] = entry
        else:
            fixed[which] = entry if entry and _path(name, entry).is_file() else None
    if fixed["current"] is None and fixed["previous"] is not None:
        fixed = {"current": fixed["previous"], "previous": None}
    if fixed != state:
        _write_state(directory, fixed["current"], fixed["previous"])
    for path in legacy:
        path.unlink(missing_ok=True)


def install(name, text, now=None, digest=None, cat=None, commit="", expect=ANY):
    """Make the catalog `text` (already validated by the caller) the current one, keeping the old one for rollback.
    Returns False when it is byte for byte the current catalog. `expect`: the sha256 of the current catalog the
    caller reviewed against (None: none); when another command changed it since, nothing is installed."""
    with store.index_lock():
        return _install(name, text, now, digest, cat, commit, expect)


def _install(name, text, now=None, digest=None, cat=None, commit="", expect=ANY):
    _migrate_layout(name)
    digest = digest or hashlib.sha256(text.encode("utf-8")).hexdigest()
    state = _state(name)
    cur = state["current"]
    if expect is not ANY and (cur["sha256"] if cur else None) != expect:
        raise IndexProblem(f"index source '{name}' was changed by another appjail command while its review was shown; "
                           "nothing was installed: run the update again to review against the new catalog")
    if cur and cur["sha256"] == digest:
        if commit and cur.get("commit") != commit:  # the same catalog at another commit: record where it now is
            _write_state(base() / name, {**cur, "commit": commit}, state["previous"])
        return False
    cat = cat or catalog.parse(text)
    directory = base() / name
    entry = {"sha256": digest, "revision": cat.revision, "updated": (now or datetime.now(UTC)).strftime(manifest.TIME_FMT)}
    if commit:
        entry["commit"] = commit
    if not _path(name, entry).is_file():
        _write(_path(name, entry), text)
    new = {"current": entry, "previous": cur}
    _write_state(directory, entry, cur)  # the commit point
    _prune(name, new)
    return True


def rollback(name):
    """Swap the current and previous catalogs (so it can be undone): one write of the state. Returns (from entry,
    to entry)."""
    with store.index_lock():
        _migrate_layout(name)
        state = _state(name)
        if not state["previous"] or not _path(name, state["previous"]).is_file():
            raise IndexProblem(f"index source '{name}' has no previous catalog to roll back to")
        _write_state(base() / name, state["previous"], state["current"])
        return state["current"], state["previous"]


def sweep():
    """Rename a source that holds the built-in's name, and remove the temp files an interrupted change left behind
    (none can be in progress: every change holds the lock). Returns what was renamed, one sentence each."""
    with store.index_lock():
        notices = _migrate_registry()
        root = base()
        for stale in list(root.glob(".*.tmp")) + list(root.glob("*/.*.tmp")):
            stale.unlink(missing_ok=True)
        return notices


# -- review ---------------------------------------------------------------------------------------


def diff(old, new):
    """Compare two catalogs: apps added or removed and changed sources (a different kind, host or owner counts as an owner change)."""
    a, b = catalog.by_name(old), catalog.by_name(new)
    owner_changed, source_changed = [], []
    for name in sorted(a.keys() & b.keys()):
        x, y = a[name].source, b[name].source
        if x == y:
            continue
        if x and y and catalog.identity(x) != catalog.identity(y):
            owner_changed.append((name, x, y))
        else:
            source_changed.append((name, x or "(none)", y or "(none)"))
    return Diff(tuple(sorted(b.keys() - a.keys())), tuple(sorted(a.keys() - b.keys())),
                tuple(owner_changed), tuple(source_changed))
