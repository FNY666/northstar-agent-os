"""Browser executor instruction pack for DOM XSS etc."""
def pack(url,payload):
    if not url or not payload: return {"status":"owed"}
    return {"status":"ready","url":url,"payload":payload,"steps":["open","wait","check_alert"]}
