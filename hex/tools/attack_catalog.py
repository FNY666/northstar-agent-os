"""30+ attack technique catalog for skill matching."""
CATALOG=["sqli","xss","csrf","ssrf","xxe","ssti","idor","lfi","rfi","rce","upload","auth_bypass","jwt","oauth","cors","clickjacking","open_redirect","path_traversal","command_injection","deserialization","race_condition","business_logic","rate_limit","info_disclosure","weak_session","captcha_bypass","graphql","websocket","prototype_pollution","cache_poisoning","request_smuggling","host_header","subdomain_takeover","sqli_blind","xss_dom","xss_stored","ssrf_blind","xxe_blind","authz_bypass","session_fixation","password_reset","mfa_bypass","api_key_leak","s3_bucket","docker_escape","k8s_rbac","git_leak","backup_file"]
def count(): return len(CATALOG)
def has(name): return name in CATALOG
