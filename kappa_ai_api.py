"""Two-tier Gemini API for KAPPA. No source documents or prompts are persisted."""
import hashlib
import logging
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from decimal import Decimal, InvalidOperation

from kappa_telemetry_api import record_cost_event

from flask import Blueprint, jsonify, request

import identity_core
from document_pii_sanitizer import sanitize_document_text
from document_extraction_service import validate_extraction_result

GEMINI_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
MAX_JSON_BYTES = 256 * 1024
PAID_MODEL = os.environ.get("GEMINI_MODEL_PAID", "gemini-2.5-flash")
FREE_MODEL = os.environ.get("GEMINI_MODEL_FREE", "gemini-2.5-flash")


class GeminiUnavailable(RuntimeError):
    pass


def _safe_provider_message(value):
    message = str(value or "")[:512]
    message = re.sub(r"AIza[0-9A-Za-z_-]{20,}", "[redacted]", message)
    message = re.sub(r"(?i)(key=)[^&\s]+", r"\1[redacted]", message)
    return message


def _gemini_json(api_key, model, prompt, schema=None):
    if not isinstance(api_key, str) or not api_key.strip():
        raise GeminiUnavailable("provider_key_missing")
    payload = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.4},
    }
    if schema:
        payload["generationConfig"]["responseSchema"] = schema
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    models = [model]
    if model != "gemini-2.5-flash":
        models.append("gemini-2.5-flash")
    result = None
    for candidate_model in models:
        req = urllib.request.Request(
            GEMINI_ENDPOINT.format(model=candidate_model) + "?key=" + urllib.parse.quote(api_key),
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=35) as response:
                result = json.loads(response.read(1024 * 1024).decode("utf-8"))
            break
        except urllib.error.HTTPError as error:
            try:
                provider_body = json.loads(error.read(8192).decode("utf-8"))
            except (ValueError, UnicodeDecodeError, OSError):
                provider_body = {}
            provider_error = provider_body.get("error") if isinstance(provider_body, dict) else {}
            provider_error = provider_error if isinstance(provider_error, dict) else {}
            error_status = _safe_provider_message(provider_error.get("status"))
            error_message = _safe_provider_message(provider_error.get("message") or "Provider HTTP error")
            log_fields = {
                "event": "gemini_provider_http_error",
                "gemini_model": candidate_model,
                "http_status": int(error.code),
                "provider_error_status": error_status,
                "provider_error_message": error_message,
            }
            logging.getLogger(__name__).warning(
                json.dumps(log_fields, ensure_ascii=False, separators=(",", ":")),
                extra=log_fields,
            )
            if int(error.code) == 404 and candidate_model != models[-1]:
                continue
            raise GeminiUnavailable("provider_request_failed") from None
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as error:
            log_fields = {
                "event": "gemini_provider_transport_error",
                "gemini_model": candidate_model,
                "http_status": None,
                "provider_error_status": "TRANSPORT_ERROR",
                "provider_error_message": _safe_provider_message(getattr(error, "reason", error)),
            }
            logging.getLogger(__name__).warning(
                json.dumps(log_fields, ensure_ascii=False, separators=(",", ":")),
                extra=log_fields,
            )
            raise GeminiUnavailable("provider_request_failed") from None
    if result is None:
        raise GeminiUnavailable("provider_request_failed")
    try:
        text = result["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)
    except (KeyError, IndexError, TypeError, ValueError):
        logging.getLogger(__name__).warning(
            "gemini_provider_response_invalid",
            extra={"gemini_model": models[-1], "http_status": 200,
                   "provider_error_status": "INVALID_JSON_RESPONSE",
                   "provider_error_message": "Missing or invalid JSON candidate"},
        )
        raise GeminiUnavailable("provider_response_invalid") from None
    if not isinstance(parsed, dict):
        raise GeminiUnavailable("provider_response_invalid")
    usage = result.get("usageMetadata") or {}
    parsed["_kappa_usage"] = {
        "input_tokens": max(0, int(usage.get("promptTokenCount", 0) or 0)),
        "output_tokens": max(0, int(usage.get("candidatesTokenCount", 0) or 0)),
    }
    return parsed

def _record_usage(get_db_connection, tenant_id, session_hash, operation, usage):
    try:
        prefix = "PAID" if operation == "paid_extraction" else "FREE"
        input_rate = Decimal(os.environ.get(f"KAPPA_GEMINI_{prefix}_INPUT_BRL_PER_MILLION", "0"))
        output_rate = Decimal(os.environ.get(f"KAPPA_GEMINI_{prefix}_OUTPUT_BRL_PER_MILLION", "0"))
        input_tokens = usage.get("input_tokens", 0)
        output_tokens = usage.get("output_tokens", 0)
        cost = (Decimal(input_tokens) * input_rate + Decimal(output_tokens) * output_rate) / Decimal(1000000)
        record_cost_event(get_db_connection, tenant_id, session_hash, operation,
                          input_tokens, output_tokens, 0, cost)
    except (Exception, InvalidOperation):
        # Telemetry is best-effort and must never change the outcome of a paid or free AI request.
        return


def _auth_context():
    auth = request.headers.get("Authorization", "")
    scheme, _, token = auth.partition(" ")
    tenant_raw = request.headers.get("X-Tenant-ID", "")
    if scheme.lower() != "bearer" or not token or token.strip() != token or len(token) > 512:
        return None, None, (jsonify({"status": "erro", "mensagem": "Autenticação necessária."}), 401)
    try:
        tenant_id = str(uuid.UUID(tenant_raw))
        token_hash = identity_core.hash_session_token(token)
    except (ValueError, TypeError, AttributeError):
        return None, None, (jsonify({"status": "erro", "mensagem": "Sessão ou tenant inválido."}), 401)
    return token_hash, tenant_id, None


def _contains_raw_document(data, allow_text_document=False):
    forbidden = {"document", "raw_document", "file", "file_base64", "attachment", "resume_text"}
    if not allow_text_document:
        forbidden.add("document_text")
    return any(key.lower() in forbidden for key in data)


def create_kappa_ai_blueprint(get_db_connection):
    bp = Blueprint("kappa_ai", __name__)

    @bp.after_request
    def security_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @bp.post("/api/v1/ai/extract-document")
    def extract_document():
        token_hash, tenant_id, error = _auth_context()
        if error:
            return error
        if not request.is_json:
            return jsonify({"status": "erro", "mensagem": "Envie JSON."}), 400
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or _contains_raw_document(data, allow_text_document=True) or set(data)-{"request_id","document_text","credits"}:
            return jsonify({"status": "erro", "mensagem": "Formato inválido; somente texto extraído e request_id são aceitos nesta rota."}), 400
        try:
            request_id = str(uuid.UUID(str(data.get("request_id", ""))))
        except (ValueError, TypeError, AttributeError):
            return jsonify({"status": "erro", "mensagem": "request_id deve ser UUID."}), 400
        source = data.get("document_text")
        # The document_text field is accepted only for this paid extraction route.
        if not isinstance(source, str) or not source.strip() or len(source) > 200000:
            return jsonify({"status": "erro", "mensagem": "document_text inválido ou acima de 200 mil caracteres."}), 400
        try:
            credits = data.get("credits", 1)
            if isinstance(credits, bool) or not isinstance(credits, int) or not 1 <= credits <= 1000:
                raise ValueError()
            # First deterministic pass. Original and sanitized text are never persisted.
            sanitized = sanitize_document_text(source)
            if not sanitized.text.strip():
                return jsonify({"status": "erro", "mensagem": "Documento sem conteúdo útil após sanitização."}), 422
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT user_id FROM public.kappa_resolve_session_tenant_context(%s,%s,false)",
                        (token_hash, tenant_id),
                    )
                    identity = cur.fetchone()
                    if not identity or not identity[0]:
                        return jsonify({"status": "erro", "mensagem": "Sessão inválida ou tenant sem vínculo ativo."}), 401
                    user_id = identity[0]
                    cur.execute(
                        """INSERT INTO public.kappa_ai_extraction_requests
                           (request_id,tenant_id,user_id,status,credits,created_at,updated_at)
                           VALUES (%s,%s,%s,'created',%s,now(),now())
                           ON CONFLICT (tenant_id,user_id,request_id) DO NOTHING
                           RETURNING request_id""",
                        (request_id, tenant_id, user_id, credits),
                    )
                    created = cur.fetchone()
                    if not created:
                        cur.execute(
                            """SELECT status,result_json,credits FROM public.kappa_ai_extraction_requests
                               WHERE tenant_id=%s AND user_id=%s AND request_id=%s""",
                            (tenant_id, user_id, request_id),
                        )
                        existing = cur.fetchone()
                        if not existing or existing[2] != credits:
                            conn.rollback()
                            return jsonify({"status": "erro", "mensagem": "Conflito de idempotência."}), 409
                        conn.commit()
                        if existing[0] == "completed":
                            return jsonify({"status": "ok", "request_id": request_id, "state": "completed", "extraction": existing[1], "replayed": True}), 200
                        return jsonify({"status": "ok", "request_id": request_id, "state": existing[0], "replayed": True}), 202
                    cur.execute(
                        "SELECT debited,balance,reason FROM public.kappa_debit_paid_ai_credit_for_session(%s,%s,%s,%s)",
                        (token_hash, tenant_id, request_id, credits),
                    )
                    debit = cur.fetchone()
                    if not debit or not debit[0] or debit[2] != "debited":
                        cur.execute(
                            "UPDATE public.kappa_ai_extraction_requests SET status='created',updated_at=now() WHERE tenant_id=%s AND user_id=%s AND request_id=%s",
                            (tenant_id, user_id, request_id),
                        )
                        conn.commit()
                        return jsonify({"status": "erro", "mensagem": "Créditos insuficientes ou reserva não autorizada.", "state": "refunded"}), 402
                    cur.execute(
                        "UPDATE public.kappa_ai_extraction_requests SET status='debited',updated_at=now() WHERE tenant_id=%s AND user_id=%s AND request_id=%s",
                        (tenant_id, user_id, request_id),
                    )
                conn.commit()
            # A second sanitizer pass is deliberately applied at the provider boundary.
            outbound = sanitize_document_text(sanitized.text).text
            api_key = os.environ.get("GEMINI_API_KEY_PAID", "")
            if not api_key:
                raise GeminiUnavailable("provider_key_missing")
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("UPDATE public.kappa_ai_extraction_requests SET status='processing',updated_at=now() WHERE tenant_id=%s AND user_id=%s AND request_id=%s AND status='debited'", (tenant_id,user_id,request_id))
                conn.commit()
            schema = {
                "type": "OBJECT",
                "properties": {
                    "courses": {"type": "ARRAY", "items": {"type": "OBJECT", "properties": {"name": {"type": "STRING"}, "institution": {"type": "STRING"}, "workload_hours": {"type": "INTEGER"}, "completion_date": {"type": "STRING"}, "summary": {"type": "STRING"}}, "required": ["name"]}},
                    "skills": {"type": "ARRAY", "items": {"type": "OBJECT", "properties": {"name": {"type": "STRING"}, "level": {"type": "STRING"}, "evidence": {"type": "STRING"}}, "required": ["name"]}},
                    "achievements": {"type": "ARRAY", "items": {"type": "OBJECT", "properties": {"statement": {"type": "STRING"}, "evidence": {"type": "STRING"}}, "required": ["statement"]}},
                },
                "required": ["courses", "skills", "achievements"],
            }
            result = _gemini_json(api_key, PAID_MODEL, "Extraia somente dados profissionais do texto anonimizado. Não invente fatos. Retorne JSON conforme schema.\n" + outbound, schema)
            result = validate_extraction_result(result)
            with get_db_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        """UPDATE public.kappa_ai_extraction_requests SET status='completed',result_json=%s::jsonb,updated_at=now()
                           WHERE tenant_id=%s AND user_id=%s AND request_id=%s AND status='processing'""",
                        (json.dumps(result, ensure_ascii=False),tenant_id,user_id,request_id),
                    )
                conn.commit()
            return jsonify({"status":"ok","request_id":request_id,"state":"completed","extraction":result,"charged_credits":credits,"stored_document":False}), 200
        except GeminiUnavailable as exc:
            state = "refund_pending"
            try:
                with get_db_connection() as conn:
                    with conn.cursor() as cur:
                        cur.execute("SELECT refunded,balance,reason FROM public.kappa_refund_paid_ai_credit_for_session(%s,%s,%s,%s)", (token_hash,tenant_id,request_id,credits))
                        refund=cur.fetchone()
                        state = "refunded" if refund and refund[0] else "refund_pending"
                        cur.execute("UPDATE public.kappa_ai_extraction_requests SET status=%s,updated_at=now() WHERE tenant_id=%s AND user_id=%s AND request_id=%s", (state,tenant_id,user_id,request_id))
                    conn.commit()
            except Exception:
                state = "refund_pending"
            status_code = 503
            return jsonify({"status":"indisponivel","request_id":request_id,"state":state,"mensagem":"Provedor de IA indisponível; documento não foi armazenado."}), status_code
        except Exception:
            # If a debit was made, attempt an idempotent refund. Never log document text.
            state = "refund_pending"
            try:
                if "user_id" in locals() and "credits" in locals():
                    with get_db_connection() as conn:
                        with conn.cursor() as cur:
                            cur.execute("SELECT refunded,balance,reason FROM public.kappa_refund_paid_ai_credit_for_session(%s,%s,%s,%s)", (token_hash,tenant_id,request_id,credits))
                            refund = cur.fetchone()
                            state = "refunded" if refund and refund[0] else "refund_pending"
                            cur.execute("UPDATE public.kappa_ai_extraction_requests SET status=%s,updated_at=now() WHERE tenant_id=%s AND user_id=%s AND request_id=%s AND status IN ('debited','processing','refund_pending')", (state,tenant_id,user_id,request_id))
                        conn.commit()
            except Exception:
                state = "refund_pending"
            return jsonify({"status":"erro","request_id":request_id,"state":state,"mensagem":"Não foi possível concluir a extração. Consulte o estado antes de tentar novamente."}), 503

    @bp.post("/api/v1/ai/editorial-plan")
    def editorial_plan():
        token_hash, tenant_id, error = _auth_context()
        if error:
            return error
        if not request.is_json:
            return jsonify({"status":"erro","mensagem":"Envie JSON."}),400
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or _contains_raw_document(data):
            return jsonify({"status":"erro","mensagem":"A camada gratuita aceita apenas JSON técnico anonimizado; documentos brutos são bloqueados."}),400
        allowed={"skills","courses","career_goal","topics","posts_per_week","days","timezone","format","manual_metrics"}
        if set(data)-allowed:
            return jsonify({"status":"erro","mensagem":"Campos não permitidos."}),400
        try:
            sanitized=json.loads(json.dumps(data,ensure_ascii=False))
            metrics=sanitized.get("manual_metrics",[])
            if not isinstance(metrics,list) or len(metrics)>30:
                raise ValueError()
            normalized_metrics=[]
            for metric in metrics:
                if not isinstance(metric,dict) or set(metric)-{"impressions","likes","comments","format","recorded_at"}:
                    raise ValueError()
                values={}
                for key_name in ("impressions","likes","comments"):
                    number=metric.get(key_name,0)
                    if isinstance(number,bool) or not isinstance(number,int) or not 0<=number<=100000000:
                        raise ValueError()
                    values[key_name]=number
                used_format=metric.get("format")
                if used_format not in {"text","infographic_png"}:
                    raise ValueError()
                recorded_at=metric.get("recorded_at","")
                if not isinstance(recorded_at,str) or len(recorded_at)>40:
                    raise ValueError()
                values.update({"format":used_format,"recorded_at":recorded_at})
                normalized_metrics.append(values)
            sanitized["manual_metrics"]=normalized_metrics
            blob=json.dumps(sanitized,ensure_ascii=False)
            if len(blob)>20000:
                raise ValueError()
            def clean(value):
                if isinstance(value,str): return sanitize_document_text(value).text[:1200]
                if isinstance(value,list): return [clean(v) for v in value[:50]]
                if isinstance(value,dict): return {str(k)[:60]:clean(v) for k,v in list(value.items())[:50]}
                if value is None or isinstance(value,(int,float,bool)): return value
                raise ValueError()
            clean_data=clean(sanitized)
            key=os.environ.get("GEMINI_API_KEY_FREE","")
            prompt=("Crie planejamento de LinkedIn em português brasileiro, usando somente dados técnicos anonimizados. "
                "Compare métricas manuais de impressões, curtidas e comentários por formato (text versus infographic_png), "
                "ajustando temas, ganchos e formatos sem alegar causalidade com amostras pequenas. Não invente dados ou experiência. "
                "Cada post deve incluir day, topic, post_text, visual_prompt e infographic. "
                "infographic contém category_tag, headline, subheadline, visual_diagram, steps e golden_tip. "
                "visual_diagram contém type (table_lookup, process_flow, metric_bars ou comparison) e data como objeto JSON prático. "
                "steps contém 3 ou 4 objetos title e explanation; cada explicação tem 2-3 frases práticas e pode usar [[green:conceito]], "
                "[[red:formula_ou_alerta]] e [[amber:destaque]]. golden_tip é um resumo acionável para o rodapé. "
                "Sem marcas, logos ou marca d'água. JSON: {posts:[{day,topic,post_text,visual_prompt,infographic:{category_tag,headline,subheadline,visual_diagram:{type,data},steps:[{title,explanation}],golden_tip}}]}\\n"
                +json.dumps(clean_data,ensure_ascii=False))
            plan=_gemini_json(key,FREE_MODEL,prompt)
            usage = plan.pop("_kappa_usage", {})
            _record_usage(get_db_connection, tenant_id, token_hash, "free_editorial", usage)
            posts=plan.get("posts")
            if not isinstance(posts,list) or not 1<=len(posts)<=14:
                raise GeminiUnavailable("invalid_editorial_plan")
            for post in posts:
                if not isinstance(post,dict) or set(post)!={"day","topic","post_text","visual_prompt","infographic"}:
                    raise GeminiUnavailable("invalid_editorial_plan")
                for k in ("day","topic","post_text","visual_prompt"):
                    if not isinstance(post[k],str) or not post[k].strip() or len(post[k])>3000:
                        raise GeminiUnavailable("invalid_editorial_plan")
                info=post["infographic"]
                if not isinstance(info,dict) or set(info)!={"category_tag","headline","subheadline","visual_diagram","steps","golden_tip"}:
                    raise GeminiUnavailable("invalid_editorial_plan")
                for k,limit in (("category_tag",40),("headline",120),("subheadline",180),("golden_tip",360)):
                    if not isinstance(info[k],str) or not info[k].strip() or len(info[k])>limit:
                        raise GeminiUnavailable("invalid_editorial_plan")
                diagram=info["visual_diagram"]
                if not isinstance(diagram,dict) or set(diagram)!={"type","data"} or diagram["type"] not in {"table_lookup","process_flow","metric_bars","comparison"} or not isinstance(diagram["data"],dict) or len(json.dumps(diagram["data"],ensure_ascii=False))>1800:
                    raise GeminiUnavailable("invalid_editorial_plan")
                steps=info["steps"]
                if not isinstance(steps,list) or not 3<=len(steps)<=4:
                    raise GeminiUnavailable("invalid_editorial_plan")
                for step in steps:
                    if not isinstance(step,dict) or set(step)!={"title","explanation"} or not isinstance(step["title"],str) or not 1<=len(step["title"])<=80 or not isinstance(step["explanation"],str) or not 80<=len(step["explanation"])<=650:
                        raise GeminiUnavailable("invalid_editorial_plan")
            return jsonify({"status":"ok","plan":posts,"metrics_studied":bool(normalized_metrics),"approval_required":True}),200
        except GeminiUnavailable:
            return jsonify({"status":"indisponivel","mensagem":"Planejamento gratuito temporariamente indisponível."}),503
        except (ValueError,TypeError):
            return jsonify({"status":"erro","mensagem":"JSON técnico inválido ou excessivo."}),400

    @bp.post("/api/v1/ai/assistant-chat")
    def assistant_chat():
        token_hash, tenant_id, error = _auth_context()
        if error:
            return error
        if not request.is_json:
            return jsonify({"status":"erro","mensagem":"Envie JSON."}),400
        data=request.get_json(silent=True)
        if not isinstance(data,dict) or _contains_raw_document(data) or set(data)-{"assistant","message","context"}:
            return jsonify({"status":"erro","mensagem":"Chat aceita somente dúvidas gerais e contexto textual curto; documentos brutos são bloqueados."}),400
        assistant=data.get("assistant","Murici")
        message=data.get("message")
        context=data.get("context","")
        if assistant not in {"Murici","Lyla"} or not isinstance(message,str) or not 2<=len(message.strip())<=4000 or not isinstance(context,str) or len(context)>2000:
            return jsonify({"status":"erro","mensagem":"Mensagem ou contexto inválido."}),400
        clean_message=sanitize_document_text(message).text
        clean_context=sanitize_document_text(context).text
        api_key = os.environ.get("GEMINI_API_KEY_FREE", "").strip()
        if not api_key:
            return jsonify({"status": "indisponivel", "codigo": "gemini_free_key_missing",
                "mensagem": "O chat IA está indisponível porque a chave gratuita do Gemini não está configurada no servidor KAPPA."}), 503
        try:
            answer = _gemini_json(api_key, FREE_MODEL,
                "Você é o avatar de carreira " + assistant + ". Responda dúvidas gerais de carreira em português. Não aceite nem solicite documentos brutos; não invente dados do usuário. Retorne JSON {answer:string}.\\nPergunta: " + clean_message + "\\nContexto técnico: " + clean_context)
            usage = answer.pop("_kappa_usage", {})
            _record_usage(get_db_connection, tenant_id, token_hash, "free_assistant", usage)
            response = answer.get("answer")
            if not isinstance(response, str) or not response.strip() or len(response) > 5000:
                raise GeminiUnavailable("invalid_chat_response")
            response = sanitize_document_text(response).text
            return jsonify({"status": "ok", "assistant": assistant, "answer": response}), 200
        except GeminiUnavailable as failure:
            if str(failure) == "provider_request_failed":
                code = "provider_temporarily_unavailable"
                message = "O servidor KAPPA ou o provedor Gemini está iniciando ou temporariamente indisponível. Aguarde alguns segundos e tente novamente."
            else:
                code = "assistant_response_unavailable"
                message = "O assistente não conseguiu validar a resposta. Tente novamente em instantes."
            return jsonify({"status": "indisponivel", "codigo": code, "mensagem": message}), 503

    return bp
