"""Skill matching: asset feature -> play, no hit returns None (no invent)."""
PLAYS={
 "Login Admin":("sqli_login","token"),
 "Login Jim":("sqli_login","token"),
 "Confidential Document":("ftp_read","acquisitions"),
 "Exposed Metrics":("metrics","prometheus"),
 "Security Policy":("well_known","security.txt"),
 "DOM XSS":("dom_xss","payload_reflected"),
 "Manipulate Basket":("basket_idor","other_basket"),
 "Forged Feedback":("feedback_forge","user_id_mismatch"),
}
def match(name):
    return PLAYS.get(name)
def judge(name,solved):
    if name in solved: return "hit"
    if solved: return "miss"
    return "inconclusive"

# Juice extra plays (class: info disclosure)
PLAYS.update({
 "Error Handling": ("error_probe", "stack_trace"),
 "Score Board": ("score_board", "challenges_list"),
 "Admin Section": ("admin_route", "administration"),
 "Zero Stars": ("feedback_zero", "rating_0"),
 "Weird Crypto": ("crypto_weak", "md5_hash"),
})

# DVWA plays (class: classic web)
PLAYS.update({
 "DVWA SQLi": ("sqli_union", "First name"),
 "DVWA XSS": ("xss_reflected", "alert"),
 "DVWA Exec": ("cmd_inject", "uid="),
 "DVWA FI": ("file_include_abs", "root:"),
 "DVWA Brute": ("brute_login", "Welcome"),
})

# Tianji shop plays (class: spring actuator / spa)
PLAYS.update({
 "Tianji Actuator Env": ("actuator_env", "propertySources"),
 "Tianji Heapdump": ("actuator_heapdump", "heap"),
 "Tianji Reset": ("unauth_reset", "reset_ok"),
 "Tianji Session": ("session_leak", "session"),
 "Tianji Products": ("unauth_products", "products"),
})

# Juice auth plays
PLAYS.update({
 "Login Bender": ("sqli_login", "token"),
 "Login MC SafeSearch": ("weak_password", "token"),
 "Reset Bender Password": ("password_reset", "token"),
 "Reset Jim Password": ("password_reset", "token"),
 "Reset Bjoern Password": ("password_reset", "token"),
})
