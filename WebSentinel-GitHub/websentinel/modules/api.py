"""Public API endpoint inspection."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin

from websentinel.core.http import SafeHttpClient
from websentinel.modules._base import clamp_score, make_issue, normalize_recommendations
from websentinel.utils.validators import normalize_target

DOC_PATHS = ["/openapi.json","/swagger.json","/api-docs","/docs","/redoc"]


def analyze_api(url: str, client: SafeHttpClient) -> dict[str, Any]:
    target = normalize_target(url)
    result = client.get(target.url)
    response = result.response
    try:
        content_type = response.headers.get("Content-Type", "")
        body, truncated = client.read_text(result, max_bytes=client.settings.max_response_bytes, truncate=True, close=True)
    finally:
        try: response.close()
        except Exception: pass

    json_data=None; json_error=None
    if 'json' in content_type.lower() or body.lstrip().startswith(('{','[')):
        try: json_data=json.loads(body)
        except Exception as exc: json_error=str(exc)

    base=f"{target.scheme}://{target.hostname}"
    if (target.scheme=='http' and target.port!=80) or (target.scheme=='https' and target.port!=443):
        base += f":{target.port}"
    docs=[]
    for pth in DOC_PATHS:
        if client.remaining_requests <= 0: break
        doc_url = urljoin(base + '/', pth.lstrip('/'))
        try:
            dr = client.get(doc_url, follow_redirects=True, redirect_scope='same-site')
            dresp = dr.response
            try:
                dbody,_ = client.read_text(dr, max_bytes=200_000, truncate=True, close=True)
            finally:
                try: dresp.close()
                except Exception: pass
            if dresp.status_code < 400:
                is_json = 'json' in (dresp.headers.get('Content-Type') or '').lower() or dbody.lstrip().startswith('{')
                docs.append({'url':dr.url,'status_code':dresp.status_code,'content_type':dresp.headers.get('Content-Type'),'looks_like_json':is_json})
        except Exception:
            continue

    issues=[]; recs=[]; score=100
    if response.status_code >= 500:
        score -= 40
        issues.append(make_issue('high','Server error',f'Endpoint returned HTTP {response.status_code}.','Investigate API availability and server errors.'))
    elif response.status_code >= 400:
        score -= 15
        issues.append(make_issue('medium','Client/error response',f'Endpoint returned HTTP {response.status_code}.','Verify endpoint URL, method expectations, and authorization requirements.'))
    if json_error:
        score -= 10
        issues.append(make_issue('low','Invalid JSON',f'Response looked like JSON but could not be parsed: {json_error}','Return valid JSON with correct Content-Type.'))
    if not docs:
        recs.append({'severity':'info','priority':'info','module':'api','recommendation':'Consider publishing public API documentation (OpenAPI/Swagger) if appropriate.'})

    formatted_json=None
    if json_data is not None:
        try: formatted_json=json.dumps(json_data, indent=2, ensure_ascii=False)[:20000]
        except Exception: formatted_json=None

    headers=list(response.headers.items())[:60]
    return {"url":result.url,"requested_url":target.url,"status_code":response.status_code,"reason":response.reason,"content_type":content_type,"response_ms":round(result.response_ms,2),"headers":headers,"is_json":json_data is not None,"json_error":json_error,"json_preview":formatted_json,"body_preview":body[:5000] if formatted_json is None else None,"truncated":truncated,"public_docs":docs,"score":clamp_score(score),"criteria":["HTTP status","Content-Type/format","JSON parseability","Public documentation indicators"],"issues":issues,"recommendations":normalize_recommendations(recs),"limitations":["Only GET inspection of the provided endpoint is performed.","Does not authenticate, mutate data, or fuzz parameters.","Public docs discovery checks only common paths on the same origin."]}
