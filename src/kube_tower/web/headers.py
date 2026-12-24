"""Security headers of every answer of the UI and the API.

kube-tower must not be framed by another site (clickjacking: a page that shows kube-tower under a decoy
and gets a click on Rescan or Clear the Trivy cache), must not tell other sites the URLs of its pages, and
browsers must not guess the type of what it serves. `frameAncestors` lists the origins allowed to frame it
(a dashboard showing it in an iframe): none by default.
"""

from __future__ import annotations

from fastapi import FastAPI, Request

HSTS = "max-age=31536000"  # one year, the subdomains are not kube-tower's to decide


def security_headers(frame_ancestors: list[str]) -> dict[str, str]:
    ancestors = " ".join(frame_ancestors) or "'none'"
    headers = {
        "Content-Security-Policy": f"frame-ancestors {ancestors}; base-uri 'self'; object-src 'none'",
        "Referrer-Policy": "same-origin",
        "X-Content-Type-Options": "nosniff",
    }
    if not frame_ancestors:  # older browsers, which ignore frame-ancestors
        headers["X-Frame-Options"] = "DENY"
    return headers


def add_security_headers(app: FastAPI, frame_ancestors: list[str]) -> None:
    headers = security_headers(frame_ancestors)

    @app.middleware("http")
    async def set_security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in headers.items():
            response.headers.setdefault(name, value)  # Dex (/api/dex/) sets some of its own
        # Behind a TLS proxy the scheme comes from X-Forwarded-Proto (uvicorn --proxy-headers).
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", HSTS)
        return response
