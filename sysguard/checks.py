"""Pure, side-effect-free health and security checks."""

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    message: str
    detail: dict = field(default_factory=dict)


def evaluate_memory(meminfo: dict[str, int], warn_below: float = 20.0,
                    critical_below: float = 10.0) -> Finding:
    total = meminfo.get("MemTotal")
    available = meminfo.get("MemAvailable")
    if not total or total < 0 or available is None or available > total:
        return Finding("memory", "unknown", "MemTotal/MemAvailable missing or invalid")
    percent = 100.0 * available / total
    if percent < critical_below:
        severity = "critical"
    elif percent < warn_below:
        severity = "warning"
    else:
        severity = "ok"
    return Finding("memory", severity, f"available memory: {percent:.1f}%",
                   {"available_percent": round(percent, 2)})


def evaluate_load(loadavg: dict, cpu_count: int, warn_factor: float = 2.0,
                  critical_factor: float = 4.0, cpu_source: str = "host") -> Finding:
    one = loadavg.get("one")
    if one is None or not cpu_count or cpu_count <= 0:
        return Finding("load", "unknown", "load average or CPU count unavailable")
    ratio = one / cpu_count
    if ratio >= critical_factor:
        severity = "critical"
    elif ratio >= warn_factor:
        severity = "warning"
    else:
        severity = "ok"
    return Finding("load", severity, f"1m load per CPU: {ratio:.2f}",
                   {"load1_per_cpu": round(ratio, 2), "cpu_source": cpu_source})


_KBD_KEY = "kbdinteractiveauthentication"
_KBD_ALIASES = {_KBD_KEY, "challengeresponseauthentication"}

_INSECURE_SSH = {
    "permitrootlogin": ("ssh.root_login", "yes", "PermitRootLogin allows direct root login"),
    "passwordauthentication": ("ssh.password_auth", "yes", "PasswordAuthentication allows brute-force logins"),
    "x11forwarding": ("ssh.x11_forwarding", "yes", "X11Forwarding is enabled"),
    _KBD_KEY: ("ssh.kbd_interactive_auth", "yes",
               "KbdInteractiveAuthentication can allow PAM/password logins"),
}


def check_ssh_config(text: str) -> list[Finding]:
    """Flag effective risky sshd_config values using sshd's first-assignment-wins rule."""
    scope = "global"
    source: str | None = None
    effective: dict[tuple[str, str], tuple[str, tuple[str, str, str], str | None]] = {}
    include_errors: list[Finding] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# source:"):
            source = stripped.split(":", 1)[1].strip()
            continue
        if stripped.startswith("# include-error:"):
            # An Include cycle or depth cap means part of the config was not
            # audited; fail closed with unknown instead of an all-clear.
            reason, _, path = stripped.split(":", 1)[1].strip().partition(" ")
            include_errors.append(Finding(
                "ssh", "unknown",
                f"sshd Include could not be fully expanded ({reason})",
                {"path": path.strip(), "reason": reason}))
            continue
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0], parts[1].split("#", 1)[0].strip()
        if "=" in key:
            key, _, value = key.partition("=")
            value = value.split("#", 1)[0].strip()
        key = key.lower()
        if key in _KBD_ALIASES:
            # sshd treats the deprecated name as the same keyword: the first
            # assignment of either spelling wins within a scope.
            key = _KBD_KEY
        if key == "match":
            scope = f"Match {value}"
            continue
        rule = _INSECURE_SSH.get(key)
        if rule:
            # sshd uses the first obtained value for each keyword in a scope.
            effective.setdefault((key, scope), (value.lower(), rule, source))
    findings = []
    for (_key, scope), (value, rule, finding_source) in effective.items():
        if value != rule[1]:
            continue
        detail = {"scope": scope}
        if finding_source:
            detail["source"] = finding_source
        findings.append(Finding(rule[0], "warning", rule[2], detail))
    return findings + include_errors


def evaluate_disk(used_percent: float, warn_at: float = 85.0, critical_at: float = 95.0,
                  *, path: str | None = None, total_bytes: int | None = None,
                  used_bytes: int | None = None, available_bytes: int | None = None) -> Finding:
    if used_percent >= critical_at:
        severity = "critical"
    elif used_percent >= warn_at:
        severity = "warning"
    else:
        severity = "ok"
    detail: dict = {"used_percent": round(used_percent, 2)}
    if path is not None:
        detail["path"] = path
    if total_bytes is not None:
        detail["total_bytes"] = total_bytes
    if used_bytes is not None:
        detail["used_bytes"] = used_bytes
    if available_bytes is not None:
        detail["available_bytes"] = available_bytes
    return Finding("disk", severity, f"disk usage: {used_percent:.1f}%", detail)
