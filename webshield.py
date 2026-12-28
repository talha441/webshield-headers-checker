#!/usr/bin/env python3
"""WebShield — HTTP security headers checker."""
import argparse,json,ssl,sys,urllib.request
CHECKS={"content-security-policy":("Content-Security-Policy",25,"Add a CSP to reduce XSS impact."),"strict-transport-security":("Strict-Transport-Security",20,"Enable HSTS on HTTPS sites."),"x-frame-options":("X-Frame-Options",15,"Prevent clickjacking with DENY or SAMEORIGIN."),"x-content-type-options":("X-Content-Type-Options",15,"Set nosniff."),"referrer-policy":("Referrer-Policy",15,"Use strict-origin-when-cross-origin or stricter."),"permissions-policy":("Permissions-Policy",10,"Disable unused browser features.")}
def grade_headers(headers):
    h={k.lower():v for k,v in headers.items()}; score=0; rows=[]
    for key,(name,pts,fix) in CHECKS.items():
        ok=key in h; score+=pts if ok else 0; rows.append({"header":name,"present":ok,"value":h.get(key),"fix":None if ok else fix})
    grade="A" if score>=90 else "B" if score>=75 else "C" if score>=55 else "D" if score>=35 else "F"
    return {"score":score,"grade":grade,"headers":rows}
def fetch(url):
    if "://" not in url: url="https://"+url
    req=urllib.request.Request(url,headers={"User-Agent":"WebShield/1.0 (+https://github.com/talha441)"})
    with urllib.request.urlopen(req,timeout=15,context=ssl.create_default_context()) as r:
        return r.geturl(),r.status,dict(r.headers.items())
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("url"); ap.add_argument("--json",action="store_true"); a=ap.parse_args()
    try: final,status,headers=fetch(a.url)
    except Exception as e: print(f"Could not fetch site: {e}"); return 1
    r={"url":final,"status":status,**grade_headers(headers)}
    if a.json: print(json.dumps(r,indent=2))
    else:
        print(f"{final} [{status}]\nSecurity score: {r['score']}/100  Grade: {r['grade']}")
        for x in r['headers']: print(("✅ " if x['present'] else "❌ ")+x['header']+((" — "+x['fix']) if x['fix'] else ""))
    return 0
if __name__=="__main__": sys.exit(main())
