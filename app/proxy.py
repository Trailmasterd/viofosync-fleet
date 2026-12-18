"""Authenticated HTTP + WebSocket reverse proxy for truck viofosync containers.

Routes /t/{slug} and /t/{slug}/{path:path} to http://viofosync-{slug}:8080/{path}.
"""
from __future__ import annotations

import asyncio
import json
import logging
import re

import httpx
import websockets
from fastapi import APIRouter, Depends, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import RedirectResponse, StreamingResponse
from starlette.background import BackgroundTask

from .auth import SESSION_COOKIE, require_user
from .fleet import container_name

log = logging.getLogger("fleet.proxy")

router = APIRouter()

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
}

HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def strip_portal_cookie(cookie_header: str) -> str:
    """Remove the portal's own session cookie before forwarding to a truck."""
    if not cookie_header:
        return ""
    parts = [p.strip() for p in cookie_header.split(";") if p.strip()]
    kept = [p for p in parts if not p.startswith(SESSION_COOKIE + "=")]
    return "; ".join(kept)


def rewrite_location(location: str, slug: str) -> str:
    prefix = f"/t/{slug}"
    if not location:
        return location
    if location.startswith("/") and not location.startswith("//"):
        if location == prefix or location.startswith(prefix + "/"):
            return location
        return prefix + location
    return location


def rewrite_set_cookie(cookie: str, slug: str) -> str:
    prefix = f"/t/{slug}/"
    if re.search(r";\s*path\s*=", cookie, flags=re.IGNORECASE):
        return re.sub(
            r"(;\s*path\s*=\s*)([^;]*)",
            lambda m: m.group(1) + prefix,
            cookie,
            flags=re.IGNORECASE,
        )
    return cookie + f"; Path={prefix}"


def build_prefix_script(slug: str) -> str:
    prefix_js = json.dumps(f"/t/{slug}")
    return (
        "<script>(function(){"
        f"const P={prefix_js};"
        "const ROOTS=['/api/','/static/','/setup'];"
        "function rw(u){"
        "if(typeof u!=='string'||!u)return u;"
        "if(u.startsWith(P+'/')||u===P)return u;"
        "for(const r of ROOTS){if(u===r||u.startsWith(r))return P+u;}"
        "try{"
        "const o=location.origin;"
        "if(u.startsWith(o+'/')){"
        "const rest=u.slice(o.length);"
        "for(const r of ROOTS){if(rest===r||rest.startsWith(r))return o+P+rest;}"
        "}"
        "const wsProto=location.protocol==='https:'?'wss:':'ws:';"
        "const wsBase=wsProto+'//'+location.host;"
        "if(u.startsWith(wsBase+'/')){"
        "const rest=u.slice(wsBase.length);"
        "for(const r of ROOTS){if(rest===r||rest.startsWith(r))return wsBase+P+rest;}"
        "}"
        "}catch(e){}"
        "return u;"
        "}"
        "const _f=window.fetch;"
        "if(_f){window.fetch=function(input,init){"
        "if(typeof input==='string')return _f.call(this,rw(input),init);"
        "if(input&&typeof Request!=='undefined'&&input instanceof Request){"
        "const nu=rw(input.url);if(nu!==input.url)return _f.call(this,new Request(nu,input),init);"
        "}"
        "return _f.call(this,input,init);};}"
        "const _xo=XMLHttpRequest.prototype.open;"
        "XMLHttpRequest.prototype.open=function(m,u){"
        "const a=Array.from(arguments);a[1]=rw(u);return _xo.apply(this,a);};"
        "const _WS=window.WebSocket;"
        "if(_WS){window.WebSocket=function(u,p){"
        "return p!==undefined?new _WS(rw(u),p):new _WS(rw(u));};"
        "window.WebSocket.prototype=_WS.prototype;"
        "Object.assign(window.WebSocket,_WS);}"
        "const _ES=window.EventSource;"
        "if(_ES){window.EventSource=function(u,c){return new _ES(rw(u),c);};"
        "window.EventSource.prototype=_ES.prototype;}"
        "const _sa=Element.prototype.setAttribute;"
        "Element.prototype.setAttribute=function(n,v){"
        "if(typeof n==='string'&&(n.toLowerCase()==='src'||n.toLowerCase()==='href')&&typeof v==='string')v=rw(v);"
        "return _sa.call(this,n,v);};"
        "function patchProp(proto,prop){"
        "if(!proto)return;"
        "const d=Object.getOwnPropertyDescriptor(proto,prop);"
        "if(!d||!d.set)return;"
        "Object.defineProperty(proto,prop,{configurable:true,enumerable:d.enumerable,get:d.get,"
        "set:function(v){return d.set.call(this,rw(v));}});}"
        "patchProp(HTMLImageElement.prototype,'src');"
        "patchProp(HTMLMediaElement.prototype,'src');"
        "patchProp(HTMLSourceElement.prototype,'src');"
        "patchProp(HTMLAnchorElement.prototype,'href');"
        "})();</script>"
    )


def rewrite_html(html: str, slug: str) -> str:
    prefix = f"/t/{slug}"
    # Rewrite static asset tags directly so stylesheets and deferred scripts load under /t/{slug}/
    html = re.sub(
        r"""(\b(?:href|src)\s*=\s*["'])(/static/)""",
        rf"\1{prefix}\2",
        html,
        flags=re.IGNORECASE,
    )
    script = build_prefix_script(slug)
    m = re.search(r"<head[^>]*>", html, flags=re.IGNORECASE)
    if m:
        pos = m.end()
        return html[:pos] + script + html[pos:]
    return script + html


def _get_proxy_client(request: Request) -> httpx.AsyncClient:
    client = getattr(request.app.state, "proxy_client", None)
    if client is None:
        client = httpx.AsyncClient(
            follow_redirects=False,
            timeout=httpx.Timeout(connect=10.0, read=None, write=60.0, pool=10.0),
        )
        request.app.state.proxy_client = client
    return client


def _ensure_truck(app, slug: str) -> dict:
    truck = app.state.fleet.store.get(slug)
    if truck is None:
        raise HTTPException(status_code=404, detail=f"Truck '{slug}' not found.")
    return truck


@router.api_route("/t/{slug}", methods=HTTP_METHODS)
async def proxy_root_redirect(slug: str, request: Request, _user: dict = Depends(require_user)):
    _ensure_truck(request.app, slug)
    qs = f"?{request.url.query}" if request.url.query else ""
    return RedirectResponse(url=f"/t/{slug}/{qs}", status_code=307)


@router.api_route("/t/{slug}/{path:path}", methods=HTTP_METHODS)
async def proxy_http(slug: str, path: str, request: Request, _user: dict = Depends(require_user)):
    _ensure_truck(request.app, slug)
    upstream_url = f"http://{container_name(slug)}:8080/{path}"
    if request.url.query:
        upstream_url += f"?{request.url.query}"

    fwd_headers: list[tuple[str, str]] = []
    for k, v in request.headers.items():
        kl = k.lower()
        if kl in HOP_BY_HOP:
            continue
        if kl == "cookie":
            cleaned = strip_portal_cookie(v)
            if cleaned:
                fwd_headers.append((k, cleaned))
            continue
        fwd_headers.append((k, v))
    fwd_headers.append(("X-Forwarded-Prefix", f"/t/{slug}"))

    client = _get_proxy_client(request)
    body = None
    if request.method not in ("GET", "HEAD"):
        body = await request.body()

    req = client.build_request(
        method=request.method,
        url=upstream_url,
        headers=fwd_headers,
        content=body,
    )
    try:
        upstream = await client.send(req, stream=True)
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Truck '{slug}' unreachable: {exc}") from exc

    content_type = (upstream.headers.get("content-type") or "").lower()
    is_html = "text/html" in content_type

    # Build response headers, rewriting Location and Set-Cookie.
    resp_headers: list[tuple[str, str]] = []
    for k, v in upstream.headers.multi_items():
        kl = k.lower()
        if kl in HOP_BY_HOP:
            continue
        if is_html and kl in ("content-length", "content-encoding"):
            continue
        if kl == "location":
            resp_headers.append((k, rewrite_location(v, slug)))
        elif kl == "set-cookie":
            resp_headers.append((k, rewrite_set_cookie(v, slug)))
        else:
            resp_headers.append((k, v))

    if is_html:
        try:
            raw = await upstream.aread()
        finally:
            await upstream.aclose()
        text = raw.decode("utf-8", errors="replace")
        rewritten = rewrite_html(text, slug).encode("utf-8")
        resp = Response(content=rewritten, status_code=upstream.status_code)
        for k, v in resp_headers:
            resp.headers.append(k, v)
        return resp

    async def body_iter():
        if upstream.is_stream_consumed:
            if upstream.content:
                yield upstream.content
            return
        async for chunk in upstream.aiter_raw():
            yield chunk

    resp = StreamingResponse(
        body_iter(),
        status_code=upstream.status_code,
        background=BackgroundTask(upstream.aclose),
    )
    for k, v in resp_headers:
        resp.headers.append(k, v)
    return resp


@router.websocket("/t/{slug}/{path:path}")
async def proxy_websocket(slug: str, path: str, websocket: WebSocket):
    user = websocket.app.state.auth.user_from_websocket(websocket)
    if user is None:
        await websocket.close(code=4401)
        return
    if websocket.app.state.fleet.store.get(slug) is None:
        await websocket.close(code=4404)
        return

    upstream_url = f"ws://{container_name(slug)}:8080/{path}"
    if websocket.url.query:
        upstream_url += f"?{websocket.url.query}"

    extra_headers: dict[str, str] = {}
    cookie = strip_portal_cookie(websocket.headers.get("cookie", ""))
    if cookie:
        extra_headers["Cookie"] = cookie

    await websocket.accept()
    try:
        async with websockets.connect(upstream_url, additional_headers=extra_headers) as upstream:
            async def client_to_upstream():
                try:
                    while True:
                        msg = await websocket.receive()
                        if msg["type"] == "websocket.disconnect":
                            break
                        if msg.get("text") is not None:
                            await upstream.send(msg["text"])
                        elif msg.get("bytes") is not None:
                            await upstream.send(msg["bytes"])
                except WebSocketDisconnect:
                    pass

            async def upstream_to_client():
                try:
                    async for msg in upstream:
                        if isinstance(msg, bytes):
                            await websocket.send_bytes(msg)
                        else:
                            await websocket.send_text(msg)
                except Exception:
                    pass

            t1 = asyncio.create_task(client_to_upstream())
            t2 = asyncio.create_task(upstream_to_client())
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
    except Exception as exc:
        log.debug("WebSocket proxy error for %s: %s", slug, exc)
    finally:
        try:
            await websocket.close()
        except Exception:
            pass
