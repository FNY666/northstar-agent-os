#!/usr/bin/env python3
"""HEX -- DVWA AUTHENTICATED PLAY PLAN (slice 48, 2026-12-18).

Last DVWA round only probed the login page (200) and closed the
container; nothing was played authenticated. This slice makes the
platform itself emit the full authenticated plan: login flow with
CSRF token handling, security-level setup, then one probe plan per
module with the evidence marker that proves a hit. A module with no
observed marker stays owed -- plan coverage is never a score.
Module list follows stock DVWA; exact count varies by version, so
the denominator is always reported with the plan.
"""

LOGIN_FLOW = [
    {"step": "fetch_login", "path": "/login.php",
     "evidence": "user_token hidden field present"},
    {"step": "post_login", "path": "/login.php",
     "fields": ["username", "password", "user_token", "Login"],
     "evidence": "redirect to index.php, PHPSESSID set"},
    {"step": "setup_db", "path": "/setup.php",
     "fields": ["create_db", "user_token"],
     "evidence": "Database has been created"},
    {"step": "set_security", "path": "/security.php",
     "fields": ["security", "seclev_submit", "user_token"],
     "value": "low", "evidence": "security cookie = low"},
]

# module -> (path, probe kind, evidence marker proving a hit)
MODULES = {
    "brute_force": ("/vulnerabilities/brute/", "credential_pair",
                    "Welcome to the password protected area"),
    "command_injection": ("/vulnerabilities/exec/", "shell_metachar",
                          "uid= or ping output beyond target"),
    "csrf": ("/vulnerabilities/csrf/", "tokenless_password_change",
             "Password Changed"),
    "file_inclusion": ("/vulnerabilities/fi/", "path_traversal",
                       "root: line from /etc/passwd"),
    "file_upload": ("/vulnerabilities/upload/", "script_upload",
                    "succesfully uploaded + file reachable"),
    "insecure_captcha": ("/vulnerabilities/captcha/", "step_skip",
                         "Password Changed without captcha step"),
    "sqli": ("/vulnerabilities/sqli/", "union_select",
             "extra rows / version string in output"),
    "sqli_blind": ("/vulnerabilities/sqli_blind/", "boolean_oracle",
                   "exists/missing answers differ by condition"),
    "weak_session_ids": ("/vulnerabilities/weak_id/", "cookie_sequence",
                         "dvwaSession values predictable"),
    "xss_dom": ("/vulnerabilities/xss_d/", "fragment_injection",
                "payload reflected from location fragment"),
    "xss_reflected": ("/vulnerabilities/xss_r/", "reflected_payload",
                      "payload unescaped in response"),
    "xss_stored": ("/vulnerabilities/xss_s/", "stored_payload",
                   "payload persists across reload"),
    "csp_bypass": ("/vulnerabilities/csp/", "external_script_include",
                   "script from allowed host executes"),
    "javascript": ("/vulnerabilities/javascript/", "token_forge",
                   "Well done! accepted with forged token"),
    "open_redirect": ("/vulnerabilities/open_redirect/", "redirect_param",
                      "Location header to external host"),
    "authorisation_bypass": ("/vulnerabilities/authbypass/",
                             "direct_api_call",
                             "user data returned without admin session"),
}


def full_plan():
    plan = [{"kind": "login_flow", **s} for s in LOGIN_FLOW]
    for name, (path, kind, marker) in MODULES.items():
        plan.append({"kind": "module", "module": name, "path": path,
                     "probe": kind, "evidence_marker": marker,
                     "status": "owed"})
    return plan


def score(observed):
    """observed: set of module names whose marker was actually seen.
    Unknown names never count; denominator is the full catalogue."""
    hit = [m for m in MODULES if m in observed]
    return {"hit": len(hit), "total": len(MODULES),
            "hit_modules": hit,
            "owed": [m for m in MODULES if m not in observed]}
