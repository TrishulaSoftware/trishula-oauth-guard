"""
Trishula OAuth Guard — OAuth Token Hygiene Scanner
Detects overprivileged scopes, stale tokens, lateral pivot risks, and unsafe
OAuth configurations. Built post-Vercel/Context.ai breach.

Zero dependencies. SHA-256 attestation.
"""
import re, json, hashlib, os
from datetime import datetime, timezone
from pathlib import Path

DANGEROUS_SCOPES = {
    "admin": {"severity": "CRITICAL", "desc": "Full administrative access — enables lateral movement"},
    "write:org": {"severity": "CRITICAL", "desc": "Can modify organization settings"},
    "delete_repo": {"severity": "CRITICAL", "desc": "Can delete repositories"},
    "repo": {"severity": "HIGH", "desc": "Full repository access including private repos"},
    "user": {"severity": "HIGH", "desc": "Read/write access to user profile"},
    "gist": {"severity": "MEDIUM", "desc": "Can create/delete gists — data exfiltration vector"},
    "https://www.googleapis.com/auth/admin": {"severity": "CRITICAL", "desc": "Google Workspace admin — Vercel-class breach risk"},
    "https://www.googleapis.com/auth/drive": {"severity": "HIGH", "desc": "Full Google Drive access"},
    "https://mail.google.com/": {"severity": "CRITICAL", "desc": "Full Gmail access — credential harvesting"},
    "offline_access": {"severity": "HIGH", "desc": "Refresh token — persistent access without re-auth"},
}

OAUTH_MISCONFIGS = {
    "REDIRECT_WILDCARD": {"pattern": r'redirect_uri[s]?\s*[=:]\s*["\']?\*', "severity": "CRITICAL", "desc": "Wildcard redirect URI — open redirect attack"},
    "REDIRECT_LOCALHOST": {"pattern": r'redirect_uri.*localhost', "severity": "MEDIUM", "desc": "Localhost redirect — development config in production"},
    "IMPLICIT_GRANT": {"pattern": r'(?:response_type|grant_type)\s*[=:]\s*["\']?(?:token|implicit)', "severity": "HIGH", "desc": "Implicit grant flow — token exposed in URL fragment"},
    "NO_STATE": {"pattern": r'state\s*[=:]\s*["\']?(?:none|null|false|"")', "severity": "HIGH", "desc": "CSRF state parameter disabled"},
    "NO_PKCE": {"pattern": r'code_challenge_method\s*[=:]\s*["\']?(?:none|plain)', "severity": "HIGH", "desc": "PKCE disabled or using plain method"},
    "TOKEN_IN_URL": {"pattern": r'[?&](?:access_token|token|api_key)=', "severity": "CRITICAL", "desc": "Token passed in URL query parameter"},
    "CLIENT_SECRET_EXPOSED": {"pattern": r'client_secret\s*[=:]\s*["\'][A-Za-z0-9+/=_-]{16,}', "severity": "CRITICAL", "desc": "OAuth client secret hardcoded"},
    "LONG_LIVED_TOKEN": {"pattern": r'expires_in\s*[=:]\s*(?:\d{7,}|0|never)', "severity": "HIGH", "desc": "Token with extremely long or infinite expiry"},
    "NO_SCOPE_LIMIT": {"pattern": r'scope\s*[=:]\s*["\']?\*', "severity": "CRITICAL", "desc": "Wildcard scope — grants all permissions"},
}

class OAuthGuard:
    def __init__(self):
        self._compiled = {k: re.compile(v["pattern"], re.IGNORECASE) for k, v in OAUTH_MISCONFIGS.items()}
        self._findings = []; self._scope_alerts = []; self._files_scanned = 0

    @property
    def rule_count(self):
        return len(OAUTH_MISCONFIGS) + len(DANGEROUS_SCOPES)

    def reset(self):
        self._findings = []; self._scope_alerts = []; self._files_scanned = 0

    def check_scopes(self, scopes_str):
        """Check a scope string for overprivileged permissions."""
        alerts = []
        scopes = re.split(r'[,\s]+', scopes_str.strip())
        for scope in scopes:
            scope_clean = scope.strip().lower()
            for danger_scope, info in DANGEROUS_SCOPES.items():
                if scope_clean == danger_scope.lower() or scope_clean.startswith(danger_scope.lower()):
                    alert = {"scope": scope, "severity": info["severity"], "desc": info["desc"]}
                    alerts.append(alert); self._scope_alerts.append(alert)
        return alerts

    def scan_content(self, content, filename="<inline>"):
        findings = []
        for i, line in enumerate(content.split("\n"), 1):
            if line.strip().startswith("#") or line.strip().startswith("//"): continue
            for rule_id, pat in self._compiled.items():
                if pat.search(line):
                    f = {"rule": rule_id, "severity": OAUTH_MISCONFIGS[rule_id]["severity"], "desc": OAUTH_MISCONFIGS[rule_id]["desc"], "file": filename, "line": i}
                    findings.append(f); self._findings.append(f)
            # Extract and check scopes
            scope_match = re.search(r'scope[s]?\s*[=:]\s*["\']([^"\']+)', line, re.IGNORECASE)
            if scope_match:
                self.check_scopes(scope_match.group(1))
        return findings

    def scan_file(self, filepath):
        try:
            content = Path(filepath).read_text(encoding="utf-8", errors="ignore")
            self._files_scanned += 1
            return self.scan_content(content, str(filepath))
        except (OSError, PermissionError): return []

    def scan_directory(self, dirpath, extensions=None):
        if extensions is None: extensions = {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".env", ".cfg", ".ini", ".conf"}
        findings = []
        for root, dirs, files in os.walk(dirpath):
            dirs[:] = [d for d in dirs if d not in {"node_modules", ".git", "__pycache__", "venv"}]
            for f in files:
                if Path(f).suffix.lower() in extensions:
                    findings.extend(self.scan_file(os.path.join(root, f)))
        return findings

    def generate_attestation(self):
        all_issues = self._findings + [{"rule": "OVERPRIVILEGED_SCOPE", "severity": a["severity"]} for a in self._scope_alerts]
        payload = json.dumps([{"rule": f["rule"], "severity": f["severity"]} for f in all_issues], sort_keys=True)
        return {
            "scan_id": f"oauth_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "files_scanned": self._files_scanned,
            "verdict": "CLEAN" if len(all_issues) == 0 else "OAUTH_RISKS_DETECTED",
            "total_findings": len(self._findings),
            "overprivileged_scopes": len(self._scope_alerts),
            "attestation_hash": hashlib.sha256(payload.encode()).hexdigest()
        }
