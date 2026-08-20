"""FastAPI service.

The response deliberately includes **the SQL that ran** and the full pipeline
trace. An analyst tool that shows you a number without showing you the query is
asking to be trusted rather than checked, and for anything touching business
data the query is the part a reviewer actually needs.

Run:  uvicorn app:app --reload --port 8000
"""

from functools import lru_cache
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from src.analyst.logger import logger
from src.analyst.security import (
    BodySizeLimitMiddleware,
    RateLimiter,
    SecurityHeadersMiddleware,
    client_id,
    require_api_key,
    validate_question,
)

app = FastAPI(
    title="AI Data Analyst",
    description="Natural language to SQL, with a validator and a sandbox between "
                "the model and the database.",
    version="1.0.0",
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(BodySizeLimitMiddleware)

limiter = RateLimiter()


def guard(request: Request) -> None:
    limiter.check(client_id(request))
    require_api_key(request)


@lru_cache(maxsize=1)
def _analyst():
    """Built once per process — schema introspection is not free."""
    from pathlib import Path

    from src.analyst.agent.generator import get_generator
    from src.analyst.agent.pipeline import DataAnalyst
    from src.analyst.db.schema import SchemaCatalogue, seed
    from src.analyst.utils import read_yaml

    cfg = read_yaml(Path("config/config.yaml"))
    db_path = seed(cfg.database.path)
    catalogue = SchemaCatalogue(db_path)
    catalogue.introspect()

    generate, mode = get_generator()
    analyst = DataAnalyst(
        db_path, generate, catalogue,
        max_rows=int(cfg.execution.max_rows),
        timeout_s=float(cfg.execution.timeout_s),
        max_limit=int(cfg.execution.max_limit),
    )
    return analyst, mode, catalogue


class AskRequest(BaseModel):
    question: str = Field(
        ..., json_schema_extra={"example": "What is the revenue by category?"},
    )


class AskResponse(BaseModel):
    question: str
    sql: Optional[str]
    answer: str
    ok: bool
    rejected: bool
    columns: List[str]
    rows: List[List[Any]]
    row_count: int
    truncated: bool
    warnings: List[str]
    trace: List[Dict[str, Any]]
    latency_ms: Dict[str, int]


@app.get("/health")
def health() -> dict:
    try:
        analyst, mode, catalogue = _analyst()
        return {
            "status": "ok", "database": True, "generator": mode,
            "tables": sorted(catalogue.table_names()),
        }
    except Exception as e:
        return {"status": "degraded", "database": False, "detail": str(e)}


@app.get("/schema")
def schema() -> dict:
    """The schema the model is shown. Publishing it is deliberate: it is the
    allowlist, and there is nothing secret in a list of public table names."""
    try:
        _, _, catalogue = _analyst()
        return {"tables": sorted(catalogue.table_names()), "rendered": catalogue.render()}
    except Exception as e:
        raise HTTPException(status_code=503, detail=str(e))


@app.post("/ask", response_model=AskResponse, dependencies=[Depends(guard)])
def ask(request: AskRequest) -> AskResponse:
    validate_question(request.question)

    try:
        analyst, _, _ = _analyst()
        result = analyst.ask(request.question)
    except Exception:
        logger.exception("ask failed")
        raise HTTPException(status_code=500, detail="internal error")

    return AskResponse(**result.as_dict())


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    try:
        _, mode, catalogue = _analyst()
        tables = ", ".join(sorted(catalogue.table_names()))
        status = f"<p>generator <code>{mode}</code> · tables: <code>{tables}</code></p>"
    except Exception as e:
        status = f"<p><b>Not ready.</b> {e}</p>"

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>AI Data Analyst</title><style>
 :root {{ --bg:#fbfaf8;--fg:#191712;--muted:#6b6355;--line:#e3ded3;--card:#fff;
          --ok:#2e5a4a;--bad:#8e3b3b; }}
 @media (prefers-color-scheme:dark) {{ :root {{ --bg:#131210;--fg:#edeae2;--muted:#8f8878;
   --line:#2c2a24;--card:#1b1a16;--ok:#6fbfa1;--bad:#e0817d; }} }}
 body {{ background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,sans-serif;
   margin:0;padding:2.5rem 1rem 4rem; }}
 .wrap {{ max-width:860px;margin:0 auto; }}
 h1 {{ font-size:1.5rem;margin:0 0 .2rem; }}
 form {{ display:flex;gap:.5rem;margin:1.5rem 0; }}
 input {{ flex:1;padding:.6rem .7rem;border:1px solid var(--line);
   background:var(--card);color:var(--fg);font-size:1rem; }}
 button {{ padding:.6rem 1.1rem;border:1px solid var(--fg);background:var(--fg);
   color:var(--bg);cursor:pointer; }}
 .card {{ background:var(--card);border:1px solid var(--line);padding:1rem 1.1rem;
   margin-bottom:1rem;overflow-x:auto; }}
 .lbl {{ font-size:.68rem;letter-spacing:.11em;text-transform:uppercase;
   color:var(--muted);margin-bottom:.4rem; }}
 pre {{ margin:0;font:.8rem ui-monospace,Menlo,Consolas,monospace;white-space:pre-wrap; }}
 table {{ border-collapse:collapse;font-size:.85rem;width:100%; }}
 th,td {{ text-align:left;padding:.35rem .6rem;border-bottom:1px solid var(--line); }}
 th {{ color:var(--muted);font-size:.7rem;text-transform:uppercase; }}
 .warn {{ color:var(--bad);font-size:.85rem;margin-top:.5rem; }}
 .trace div {{ font:.75rem ui-monospace,Menlo,Consolas,monospace;color:var(--muted);
   padding:.15rem 0;border-bottom:1px solid var(--line); }}
 .stage {{ color:var(--fg);font-weight:600; }}
 code {{ background:var(--line);padding:.05rem .3rem; }}
</style></head><body><div class="wrap">
<h1>AI Data Analyst</h1>
{status}
<form onsubmit="ask(event)">
  <input id="q" placeholder="What is the revenue by category?" autofocus>
  <button type="submit">Ask</button>
</form>
<div id="out"></div>
<script>
function esc(s) {{ return String(s).replace(/[<>&]/g, c => ({{'<':'&lt;','>':'&gt;','&':'&amp;'}})[c]); }}
async function ask(e) {{
  e.preventDefault();
  const q = document.getElementById('q').value.trim();
  if (!q) return;
  const out = document.getElementById('out');
  out.innerHTML = '<div class="card">running…</div>';
  try {{
    const r = await fetch('/ask', {{ method:'POST',
      headers:{{'Content-Type':'application/json'}}, body: JSON.stringify({{question:q}}) }});
    const d = await r.json();
    if (!r.ok) {{ out.innerHTML = '<div class="card">'+esc(d.detail||'error')+'</div>'; return; }}

    let html = '<div class="card"><div class="lbl">Answer</div>'+esc(d.answer);
    (d.warnings||[]).forEach(w => html += '<div class="warn">! '+esc(w)+'</div>');
    html += '</div>';

    if (d.sql) html += '<div class="card"><div class="lbl">SQL that ran</div><pre>'+esc(d.sql)+'</pre></div>';

    if (d.rows && d.rows.length) {{
      html += '<div class="card"><div class="lbl">'+d.row_count+' rows'+
              (d.truncated?' (truncated)':'')+'</div><table><tr>'+
              d.columns.map(c=>'<th>'+esc(c)+'</th>').join('')+'</tr>'+
              d.rows.slice(0,25).map(row=>'<tr>'+row.map(v=>'<td>'+esc(v)+'</td>').join('')+'</tr>').join('')+
              '</table></div>';
    }}

    html += '<div class="card"><div class="lbl">Pipeline ('+d.latency_ms.total+'ms)</div><div class="trace">'+
            d.trace.map(s=>'<div><span class="stage">'+esc(s.stage)+'</span> — '+esc(s.detail)+'</div>').join('')+
            '</div></div>';
    out.innerHTML = html;
  }} catch (err) {{ out.innerHTML = '<div class="card">request failed: '+esc(err)+'</div>'; }}
}}
</script></div></body></html>"""
