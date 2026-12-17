"""BOLA/IDOR tester for apps running on your own machine (default: OWASP Juice Shop).

Usage:
    pip install requests
    export A_EMAIL=... A_PASS=... B_EMAIL=... B_PASS=...
    python bola_tester.py
"""
import html
import os
import sys
from urllib.parse import urlparse

import requests

BASE_URL = os.getenv("BASE_URL", "http://localhost:3000")
# {bid} is replaced with the basket ID of the account that owns the resource.
ENDPOINTS = ["/rest/basket/{bid}"]
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def login(email, password):
    """Log in and return (session, basket_id)."""
    session = requests.Session()
    r = session.post(f"{BASE_URL}/rest/user/login",
                     json={"email": email, "password": password}, timeout=10)
    r.raise_for_status()
    auth = r.json()["authentication"]
    session.headers["Authorization"] = f"Bearer {auth['token']}"
    return session, auth["bid"]


def fetch(session, path):
    r = session.get(BASE_URL + path, timeout=10, allow_redirects=False)
    try:
        body = r.json()
    except ValueError:
        body = r.text
    return r.status_code, body


def judge(owner, other, anonymous):
    """Each argument is a (status, body) pair for the same URL."""
    if owner[0] != 200:
        return "SKIPPED", "Owner could not read the resource"
    if anonymous == owner:
        return "PUBLIC", "Readable without login, check whether that is intended"
    if other == owner:
        return "VULNERABLE", "Another user received the owner's data"
    if other[0] in (401, 403, 404):
        return "PROTECTED", "Access was refused"
    return "REVIEW", "Response differs, check it by hand"


def write_report(results, path="report.html"):
    rows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in row) + "</tr>"
        for row in results)
    page = f"""<!doctype html><meta charset="utf-8"><title>BOLA report</title>
<style>body{{font-family:sans-serif;margin:2rem}}td,th{{border:1px solid #999;padding:6px}}
table{{border-collapse:collapse}}</style>
<h1>Access control test report</h1><p>Target: {html.escape(BASE_URL)}</p>
<table><tr><th>Endpoint</th><th>Result</th><th>Evidence</th><th>Status (owner / other / anonymous)</th></tr>{rows}</table>
<h2>Fix for vulnerable endpoints</h2>
<p>On every request, check on the server that the logged-in user owns the requested object.</p>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)


def main():
    if urlparse(BASE_URL).hostname not in LOCAL_HOSTS:
        sys.exit("Refusing to run: this tool only tests apps on your own machine.")
    try:
        a, a_bid = login(os.environ["A_EMAIL"], os.environ["A_PASS"])
        b, _ = login(os.environ["B_EMAIL"], os.environ["B_PASS"])
    except KeyError as e:
        sys.exit(f"Missing environment variable: {e}")

    results = []
    for template in ENDPOINTS:
        path = template.format(bid=a_bid)
        owner, other, anon = (fetch(s, path) for s in (a, b, requests.Session()))
        verdict, evidence = judge(owner, other, anon)
        results.append((path, verdict, evidence, f"{owner[0]} / {other[0]} / {anon[0]}"))
        print(f"[{verdict}] {path} - {evidence}")

    write_report(results)
    print("Report saved to report.html")


if __name__ == "__main__":
    main()
