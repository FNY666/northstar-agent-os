"""30+ attack technique catalog for skill matching."""
CATALOG=["sqli","xss","csrf","ssrf","xxe","ssti","idor","lfi","rfi","rce","upload","auth_bypass","jwt","oauth","cors","clickjacking","open_redirect","path_traversal","command_injection","deserialization","race_condition","business_logic","rate_limit","info_disclosure","weak_session","captcha_bypass","graphql","websocket","prototype_pollution","cache_poisoning","request_smuggling","host_header","subdomain_takeover"]
def count(): return len(CATALOG)
def has(name): return name in CATALOG
