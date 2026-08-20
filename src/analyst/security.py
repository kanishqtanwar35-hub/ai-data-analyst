"""Request-level protections for the serving API.

A text-classification endpoint accepts arbitrary strings from the internet.
That makes it an input-handling problem before it is a machine-learning
problem, and these are the controls that matter at this scale:

  - **Body size limits** so a single request cannot exhaust memory. A
    transformer tokenizing a 200 MB string will take the process down long
    before it returns an error.
  - **Per-client rate limiting** so one caller cannot monopolise CPU. Inference
    is expensive; unbounded concurrency is a denial-of-service primitive.
  - **Optional API-key auth**, off by default so the demo runs, enforced the
    moment `API_KEY` is set — with a constant-time comparison.
  - **Security headers** so a browser hitting the docs page cannot be used to
    frame or sniff its way into something worse.

Deliberately dependency-free: no slowapi, no starlette-limiter. The whole thing
is about eighty lines, and a dependency you cannot read is a worse security
posture than code you can.
"""

import hmac
import os
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Optional

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

# Defaults are conservative on purpose. Raise them deliberately, with a reason.
MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", 1_000_000))       # 1 MB
MAX_QUESTIONS_PER_REQUEST = int(os.getenv("MAX_QUESTIONS_PER_REQUEST", 64))
MAX_QUESTION_CHARS = int(os.getenv("MAX_QUESTION_CHARS", 2_000))
RATE_LIMIT_REQUESTS = int(os.getenv("RATE_LIMIT_REQUESTS", 60))
RATE_LIMIT_WINDOW_S = int(os.getenv("RATE_LIMIT_WINDOW_S", 60))

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # The service returns JSON and one small self-contained page; nothing here
    # needs to load remote script, so the strictest policy is also the correct
    # one.
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header, value in SECURITY_HEADERS.items():
            response.headers.setdefault(header, value)
        return response


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject oversized bodies before they are read into memory.

    Checking Content-Length is not sufficient on its own — a client can lie, or
    omit it entirely with chunked encoding — but rejecting the honest oversized
    case costs nothing and removes the common accident. The per-document caps
    in `validate_texts` are the real backstop.
    """

    async def dispatch(self, request: Request, call_next):
        declared = request.headers.get("content-length")
        if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
            # Middleware must RETURN a response, not raise. Raising
            # HTTPException here happens outside the routing layer, so FastAPI's
            # exception handler never sees it and the client gets a 500 with an
            # empty body instead of the 413 the code clearly intends. This is a
            # genuinely easy mistake — the code reads correctly and the wrong
            # status only shows up when you actually exercise the path.
            return JSONResponse(
                status_code=413,
                content={"detail": f"request body exceeds {MAX_BODY_BYTES} bytes"},
                headers=SECURITY_HEADERS,
            )
        return await call_next(request)


class RateLimiter:
    """Fixed-window-per-client limiter, in memory.

    In memory means it resets on restart and does not coordinate across
    replicas — which is fine for one container and wrong for a fleet. Stated
    here rather than discovered later; use Redis when there is more than one
    process.
    """

    def __init__(self, limit: int = RATE_LIMIT_REQUESTS,
                 window_s: int = RATE_LIMIT_WINDOW_S):
        self.limit = limit
        self.window_s = window_s
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, client: str) -> None:
        now = time.monotonic()
        hits = self._hits[client]

        while hits and now - hits[0] > self.window_s:
            hits.popleft()

        if len(hits) >= self.limit:
            retry_after = int(self.window_s - (now - hits[0])) + 1
            raise HTTPException(
                status_code=429,
                detail=f"rate limit exceeded ({self.limit}/{self.window_s}s)",
                headers={"Retry-After": str(retry_after)},
            )

        hits.append(now)

        # Without this the dict grows one entry per unique client forever,
        # which is a slow memory leak that only shows up in production.
        if len(self._hits) > 10_000:
            stale = [k for k, v in self._hits.items() if not v]
            for key in stale:
                del self._hits[key]


def client_id(request: Request) -> str:
    """Identify the caller for rate limiting.

    X-Forwarded-For is trusted ONLY when TRUST_PROXY is set. Trusting it by
    default lets any client spoof its identity by sending the header and
    bypass the limiter entirely — a real and frequently shipped bug.
    """
    if os.getenv("TRUST_PROXY", "").lower() in ("1", "true", "yes"):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def require_api_key(request: Request) -> None:
    """Enforce X-API-Key when API_KEY is configured. No-op when it is not.

    Off by default so the public demo works. The comparison is constant-time:
    `==` on secrets leaks length and prefix information through timing, and
    while that is rarely the weakest link, using `compare_digest` costs nothing.
    """
    expected: Optional[str] = os.getenv("API_KEY")
    if not expected:
        return

    provided = request.headers.get("x-api-key", "")
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="invalid or missing API key")


def validate_question(question) -> None:
    """Bound the work a single request can ask for.

    This is the real limit. Content-Length can be absent or dishonest; the
    length of the string actually handed to the retriever cannot.
    """
    if not isinstance(question, str):
        raise HTTPException(status_code=422, detail="question must be a string")
    if not question.strip():
        raise HTTPException(status_code=400, detail="question must not be empty")
    if len(question) > MAX_QUESTION_CHARS:
        raise HTTPException(
            status_code=413,
            detail=f"question exceeds {MAX_QUESTION_CHARS} characters ({len(question)})",
        )
