# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

# core/loader.py — thin wrapper, keeps old API working
from core.registry import get_registry, reload_registry


def load_modules():
    """Backwards-compatible: return {name: module} for enabled records."""
    reg = get_registry()
    return {r.name: r.module for r in reg.all(enabled_only=True)}