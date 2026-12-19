# Wanda — personal hacking console
# Created by Saintpeters11 (@saintp304)
# github.com/saintp304/wanda  ·  © 2026
# MIT license — keep this credit in all copies or derivatives

"""Wanda colour system — security-meaningful colours, not just "done=green"."""

import re


class C:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"

    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"

    BG_RED     = "\033[101m"
    BG_GREEN   = "\033[102m"
    BG_YELLOW  = "\033[103m"
    BG_BLUE    = "\033[104m"
    BG_MAGENTA = "\033[105m"
    BG_CYAN    = "\033[106m"

    FG_BLACK = "\033[30m"
    FG_WHITE = "\033[97m"
    GRAY = "\033[90m"



_STATUS_COLORS = {
    "[+]": C.GREEN,
    "[SUCCESS]": C.BOLD + C.GREEN,
    "[*]": C.BLUE,
    "[INFO]": C.BLUE,
    "[!]": C.YELLOW,
    "[-]": C.RED,
    "[ERROR]": C.BOLD + C.RED,
    "[~]": C.MAGENTA,
    "[MODULE]": C.BOLD + C.MAGENTA,
}
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def colorize(text):
    """Colour status markers at the start of each line; leave other text intact."""
    if not isinstance(text, str):
        return text
    if __import__("os").environ.get("NO_COLOR"):
        return text

    lines = text.splitlines(keepends=True)
    painted = []
    for line in lines:
        visible = _ANSI_RE.sub("", line).lstrip()
        prefix = next((p for p in sorted(_STATUS_COLORS, key=len, reverse=True)
                       if visible.startswith(p)), None)
        if prefix:
            # Preserve leading whitespace and existing content, colouring only marker.
            start = len(line) - len(line.lstrip())
            marker_at = line.find(prefix, start)
            line = (line[:marker_at] + _STATUS_COLORS[prefix] + prefix
                    + C.RESET + line[marker_at + len(prefix):])
        painted.append(line)
    return "".join(painted)


def emit(*values, sep=" ", end="\n", file=None, flush=False):
    """Print with consistent semantic colours, preserving normal print() behavior."""
    import sys
    stream = file if file is not None else sys.stdout
    message = sep.join(str(value) for value in values)
    print(colorize(message), end=end, file=stream, flush=flush)


# --- structured message helpers ---

def module(title):
    """[MODULE] HEADER — magenta bold."""
    print(f"\n{C.BOLD}{C.MAGENTA}[MODULE] {title}{C.RESET}")

def info(msg):
    """[INFO] — blue."""
    print(f"{C.BLUE}[INFO]{C.RESET} {msg}")

def found(msg):
    """[+] — green (a real positive finding, not just 'done')."""
    print(f"{C.GREEN}[+]{C.RESET} {msg}")

def warn(msg):
    """[!] — yellow (something to pay attention to)."""
    print(f"{C.YELLOW}[!]{C.RESET} {msg}")

def err(msg):
    """[-] — red (failure / bad)."""
    print(f"{C.RED}[-]{C.RESET} {msg}")

def partial(msg):
    """[~] — magenta (partial hit, needs manual verify)."""
    print(f"{C.MAGENTA}[~]{C.RESET} {msg}")

def success(msg):
    """[SUCCESS] — green bold."""
    print(f"\n{C.BOLD}{C.GREEN}[SUCCESS] {msg}{C.RESET}")

def divider():
    print(f"{C.DIM}{'─' * 54}{C.RESET}")

def severity_badge(level):
    """Return coloured badge for HIGH / MEDIUM / LOW / INFO."""
    mapping = {
        "HIGH":   C.BG_RED    + C.FG_WHITE + C.BOLD,
        "MEDIUM": C.BG_YELLOW + C.FG_BLACK + C.BOLD,
        "LOW":    C.BG_CYAN   + C.FG_BLACK + C.BOLD,
        "INFO":   C.BG_BLUE   + C.FG_WHITE,
    }
    pre = mapping.get(level.upper(), C.BG_BLUE + C.FG_WHITE)
    return f"{pre} {level.upper()} {C.RESET}"

def finding(level, title, detail=""):
    """Print one finding with its severity badge."""
    badge = severity_badge(level)
    line = f"  {badge} {title}"
    if detail:
        line += f"  {C.DIM}— {detail}{C.RESET}"
    print(line)
