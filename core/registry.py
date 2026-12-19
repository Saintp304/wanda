# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# core/registry.py — REPLACE. short_desc hard-capped to 32 chars.
import importlib.util
import os
import json
import time

REQUIRED_KEYS = ("name", "category", "description")
CATEGORIES = {
    "recon", "web", "creds", "exploit", "session",
    "payload", "post", "osint", "util", "other",
}


class ModuleRecord:
    def __init__(self, name, module, path):
        self.name = name
        self.module = module
        self.path = path
        self.info = getattr(module, "MODULE_INFO", {})
        self.options = dict(getattr(module, "OPTIONS", {}) or {})
        self.required = list(getattr(module, "REQUIRED", []) or [])
        self.run = getattr(module, "run", None)
        self.enabled = True
        self.error = None

    @property
    def category(self):
        return self.info.get("category", "other")

    @property
    def description(self):
        return self.info.get("description", "")

    @property
    def short_desc(self):
        """Short one-liner — max 32 chars, no wrap."""
        s = self.info.get("short_desc") or self.info.get("SHORT_DESC")
        if s:
            return s[:32]
        d = self.description
        for sep in (" — ", " – ", ". "):
            if sep in d:
                d = d.split(sep, 1)[0]
                break
        if len(d) > 32:
            d = d[:29] + "..."
        return d

    def matches(self, query):
        q = query.lower()
        return (q in self.name.lower()
                or q in self.description.lower()
                or q in self.category.lower())


class Registry:
    def __init__(self, modules_dir=None, state_path=None):
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.modules_dir = modules_dir or os.path.join(base, "modules")
        self.state_path = state_path or os.path.join(base, ".wanda_modules.json")
        self.records = {}
        self.loaded_at = 0.0
        self.errors = []

    def discover(self):
        self.records = {}
        self.errors = []
        if not os.path.isdir(self.modules_dir):
            self.errors.append(f"modules dir missing: {self.modules_dir}")
            return
        for fname in sorted(os.listdir(self.modules_dir)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            name = fname[:-3]
            path = os.path.join(self.modules_dir, fname)
            self._load_one(name, path)
        self.loaded_at = time.time()
        self._apply_state()

    def _load_one(self, name, path):
        try:
            spec = importlib.util.spec_from_file_location(f"wanda_mod_{name}", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        except Exception as e:
            self.errors.append(f"{name}: import failed — {e}")
            return
        info = getattr(mod, "MODULE_INFO", None)
        if not isinstance(info, dict):
            self.errors.append(f"{name}: missing MODULE_INFO")
            return
        missing = [k for k in REQUIRED_KEYS if k not in info]
        if missing:
            self.errors.append(f"{name}: MODULE_INFO missing {missing}")
            return
        if info.get("category") not in CATEGORIES:
            info["category"] = info.get("category", "other")
        if not callable(getattr(mod, "run", None)):
            self.errors.append(f"{name}: run() missing")
            return
        if not isinstance(getattr(mod, "OPTIONS", None), dict):
            self.errors.append(f"{name}: OPTIONS must be dict")
            return
        rec = ModuleRecord(name, mod, path)
        self.records[name] = rec

    def _apply_state(self):
        if not os.path.isfile(self.state_path):
            return
        try:
            with open(self.state_path) as f:
                state = json.load(f)
            for name, enabled in state.get("enabled", {}).items():
                if name in self.records:
                    self.records[name].enabled = bool(enabled)
        except Exception:
            pass

    def save_state(self):
        state = {"enabled": {n: r.enabled for n, r in self.records.items()}}
        try:
            with open(self.state_path, "w") as f:
                json.dump(state, f, indent=2)
        except Exception:
            pass

    def get(self, name):
        return self.records.get(name)

    def all(self, enabled_only=True):
        if not enabled_only:
            return list(self.records.values())
        return [r for r in self.records.values() if r.enabled]

    def categories(self):
        cats = {}
        for r in self.records.values():
            cats.setdefault(r.category, []).append(r)
        return cats

    def search(self, query):
        return [r for r in self.records.values() if r.matches(query)]

    def enable(self, name):
        if name in self.records:
            self.records[name].enabled = True
            self.save_state()
            return True
        return False

    def disable(self, name):
        if name in self.records:
            self.records[name].enabled = False
            self.save_state()
            return True
        return False

    def reload(self):
        self.discover()

    def stats(self):
        enabled = sum(1 for r in self.records.values() if r.enabled)
        return {
            "total": len(self.records),
            "enabled": enabled,
            "errors": len(self.errors),
            "categories": {c: len(v) for c, v in self.categories().items()},
        }


_registry = None


def get_registry():
    global _registry
    if _registry is None:
        _registry = Registry()
        _registry.discover()
    return _registry


def reload_registry():
    global _registry
    if _registry is None:
        _registry = Registry()
    _registry.reload()
    return _registry
