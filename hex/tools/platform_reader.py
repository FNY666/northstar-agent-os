"""Platform reader: channel registry + ordered backend fallback + doctor."""
CHANNELS=["douyin","x","reddit","forum","youtube","bilibili"]
def doctor(live=False):
    return {"channels":len(CHANNELS),"live_test":live,"status":"ok"}
def read(channel,backends):
    for b in backends:
        r=b(channel)
        if r: return r
    return None


def douyin_parse(url):
    if "douyin.com" not in url: return {"status":"owed"}
    return {"status":"ready","url":url,"fields":["title","author","download"]}
