"""Session/tenant-bound Gmail recruitment reader and draft-only composer."""
import base64
import hashlib
import json
import os
import re
import secrets
import urllib.parse
import urllib.request
import urllib.error
import uuid
from datetime import datetime, timezone, timedelta
from email.message import EmailMessage
from urllib.request import HTTPRedirectHandler, build_opener

from cryptography.fernet import Fernet, InvalidToken
from flask import Blueprint, jsonify, redirect, request
import identity_core
from gmail_workflow import extract_message_text
from document_pii_sanitizer import sanitize_document_text

READ_SCOPE="https://www.googleapis.com/auth/gmail.readonly"
COMPOSE_SCOPE="https://www.googleapis.com/auth/gmail.compose"
SCOPES=sorted([READ_SCOPE,COMPOSE_SCOPE])
GOOGLE_AUTH="https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL="https://oauth2.googleapis.com/token"
GMAIL_BASE="https://gmail.googleapis.com/gmail/v1/users/me"
STATE_TTL=600

def _fernet():
 key=os.environ.get("TOKEN_ENCRYPTION_KEY","")
 if not key: raise RuntimeError("gmail_token_encryption_unavailable")
 return Fernet(key.encode("ascii"))

def _auth():
 raw=request.headers.get("Authorization",""); scheme,sep,token=raw.partition(" ")
 try: tenant=str(uuid.UUID(request.headers.get("X-Tenant-ID","")))
 except (ValueError,TypeError): return None,None,None,(jsonify({"status":"erro","mensagem":"Tenant inválido."}),400)
 if not sep or scheme.lower()!="bearer" or not token or token.strip()!=token or len(token)>512:
  return None,None,None,(jsonify({"status":"erro","mensagem":"Autenticação necessária."}),401)
 try: digest=identity_core.hash_session_token(token)
 except Exception: return None,None,None,(jsonify({"status":"erro","mensagem":"Sessão inválida."}),401)
 return token,digest,tenant,None

class _NoRedirect(HTTPRedirectHandler):
 def redirect_request(self, req, fp, code, msg, headers, newurl):
  return None

def _opener():
 return build_opener(_NoRedirect())

def _revoke_google_token(token):
 if not token:return
 try:
  req=urllib.request.Request("https://oauth2.googleapis.com/revoke",
   data=urllib.parse.urlencode({"token":token}).encode(),
   headers={"Content-Type":"application/x-www-form-urlencoded"},method="POST")
  _opener().open(req,timeout=10).close()
 except Exception:pass

def _google_config():
 cid=os.environ.get("GOOGLE_CLIENT_ID",""); secret=os.environ.get("GOOGLE_CLIENT_SECRET",""); redirect_uri=os.environ.get("GOOGLE_GMAIL_RECRUITMENT_REDIRECT_URI","")
 if not cid or not secret or not redirect_uri or urllib.parse.urlsplit(redirect_uri).scheme!="https": raise RuntimeError("google_oauth_config_unavailable")
 return cid,secret,redirect_uri

def _post_form(url,values):
 req=urllib.request.Request(url,data=urllib.parse.urlencode(values).encode(),headers={"Content-Type":"application/x-www-form-urlencoded"},method="POST")
 with _opener().open(req,timeout=20) as res: return json.loads(res.read(262144).decode())

def _google(method,url,token,body=None,content_type="application/json"):
 headers={"Authorization":"Bearer "+token,"Accept":"application/json"}
 if body is not None: headers["Content-Type"]=content_type
 req=urllib.request.Request(url,data=body,headers=headers,method=method)
 with _opener().open(req,timeout=20) as res: return json.loads(res.read(2*1024*1024).decode()) if res.status!=204 else {}

def _connection(digest,tenant,get_db):
 with get_db() as conn:
  with conn.cursor() as cur:
   cur.execute("SELECT connection_id,google_account,access_token_ciphertext,refresh_token_ciphertext,token_expires_at FROM public.kappa_read_gmail_recruitment_token_for_session(%s,%s)",(digest,tenant))
   row=cur.fetchone()
  conn.commit()
 if not row: return None
 return row

def _access_token(row,digest,tenant,get_db):
 try: access=_fernet().decrypt(bytes(row[2])).decode()
 except (InvalidToken,ValueError,UnicodeError): raise RuntimeError("gmail_token_unavailable") from None
 if row[4] and row[4] > datetime.now(timezone.utc)+timedelta(seconds=60): return access
 try: refresh=_fernet().decrypt(bytes(row[3])).decode()
 except (InvalidToken,ValueError,UnicodeError): raise RuntimeError("gmail_refresh_unavailable") from None
 cid,secret,_=_google_config()
 data=_post_form(TOKEN_URL,{"client_id":cid,"client_secret":secret,"refresh_token":refresh,"grant_type":"refresh_token"})
 new_access=data.get("access_token"); expires=data.get("expires_in")
 if not isinstance(new_access,str) or not new_access or not isinstance(expires,int) or not 60<=expires<=86400: raise RuntimeError("gmail_refresh_failed")
 access_cipher=_fernet().encrypt(new_access.encode()); refresh_cipher=_fernet().encrypt(data["refresh_token"].encode()) if data.get("refresh_token") else None
 with get_db() as conn:
  with conn.cursor() as cur:
   cur.execute("SELECT public.kappa_update_gmail_recruitment_tokens_for_session(%s,%s,%s,%s,%s)",(digest,tenant,access_cipher,refresh_cipher,datetime.now(timezone.utc)+timedelta(seconds=expires)))
   if not cur.fetchone()[0]: raise RuntimeError("gmail_refresh_owner_changed")
  conn.commit()
 return new_access

def _headers(message):
 return {str(h.get("name","")).lower():str(h.get("value","")) for h in (message.get("payload") or {}).get("headers",[]) if isinstance(h,dict)}

def _automated(sender,headers):
 auto=headers.get("auto-submitted","").strip().lower()
 sender=sender.lower()
 ats=("greenhouse.io","lever.co","myworkday.com","gupy.io","kenoby.com","solides.com.br","workable.com","recruitee.com","smartrecruiters.com","icims.com","successfactors.com","jobvite.com","breezy.hr")
 return (auto and auto!="no") or any(x in sender for x in ("no-reply","noreply","do-not-reply","donotreply")) or any(domain in sender for domain in ats)

def _sanitize_reply(value):
 value=sanitize_document_text(value).text
 value=re.sub(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)","[CPF REMOVIDO]",value)
 value=re.sub(r"(?<!\d)\d{11}(?!\d)","[IDENTIFICADOR REMOVIDO]",value)
 value=re.sub(r"\b(?:\+?55\s?)?(?:\(?\d{2}\)?\s?)?9?\d{4}[- ]?\d{4}\b","[TELEFONE REMOVIDO]",value)
 return value[:8000]

def _event(text):
 if not re.search(r"entrevista|interview|conversa|meeting|reuni[aã]o",text,re.I): return None
 date=re.search(r"\b(\d{1,2}[/-]\d{1,2}(?:[/-]\d{2,4})?)\b",text)
 hour=re.search(r"\b([01]?\d|2[0-3])[:h]([0-5]\d)\b",text,re.I)
 return {"date":date.group(1) if date else None,"time":hour.group(0) if hour else None,"needs_confirmation":not bool(date and hour)}

def create_gmail_recruitment_blueprint(get_db_connection):
 bp=Blueprint("gmail_recruitment",__name__)
 @bp.after_request
 def _headers_out(response):
  response.headers["Cache-Control"]="no-store"; response.headers["Pragma"]="no-cache"; response.headers["X-Content-Type-Options"]="nosniff"; return response

 @bp.post("/api/v1/gmail/recruitment/consent")
 def record_consent():
  _raw,digest,tenant,error=_auth()
  if error:return error
  data=request.get_json(silent=True) if request.is_json else None
  decision=data.get("decision") if isinstance(data,dict) and set(data)=={"decision"} else None
  if decision not in {"granted","denied","revoked"}:return jsonify({"status":"erro","mensagem":"Decisão de consentimento inválida."}),400
  if decision in {"denied","revoked"}:
   try:
    existing=_connection(digest,tenant,get_db_connection)
    if existing:
     _revoke_google_token(_fernet().decrypt(bytes(existing[3])).decode())
     _revoke_google_token(_fernet().decrypt(bytes(existing[2])).decode())
   except Exception:pass
  try:
   with get_db_connection() as conn:
    with conn.cursor() as cur:
     cur.execute("SELECT decision,policy_version,event_sequence,decided_at FROM public.kappa_record_gmail_recruitment_draft_consent_for_session(%s,%s,%s)",(digest,tenant,decision))
     row=cur.fetchone()
    conn.commit()
   return jsonify({"status":"ok","decision":row[0],"policy_version":row[1],"event_sequence":row[2],"decided_at":row[3].isoformat(),"scope":"gmail.compose","draft_only":True}),200
  except Exception:return jsonify({"status":"erro","mensagem":"Não foi possível registrar o consentimento Gmail."}),503

 @bp.post("/api/v1/gmail/recruitment/oauth/start")
 def oauth_start():
  _raw,digest,tenant,error=_auth()
  if error:return error
  try:
   cid,_secret,redirect_uri=_google_config()
   data=request.get_json(silent=True) if request.is_json else {}
   if not isinstance(data,dict) or set(data)-{"client"} or data.get("client","android") not in {"android","api"}:
    return jsonify({"status":"erro","mensagem":"Cliente OAuth inválido."}),400
   mobile=data.get("client","android")=="android"
   state=("m1_" if mobile else "")+secrets.token_urlsafe(32); verifier=secrets.token_urlsafe(64); challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
   with get_db_connection() as conn:
    with conn.cursor() as cur: cur.execute("SELECT public.kappa_create_gmail_recruitment_oauth_state_for_session(%s,%s,%s,%s,%s)",(digest,tenant,hashlib.sha256(state.encode()).hexdigest(),_fernet().encrypt(verifier.encode()),STATE_TTL)); ok=cur.fetchone()[0]
    conn.commit()
   if not ok:return jsonify({"status":"erro","mensagem":"Conceda o consentimento específico para leitura de recrutamento e criação de rascunhos antes de conectar o Google."}),403
   params={"client_id":cid,"redirect_uri":redirect_uri,"response_type":"code","scope":" ".join(SCOPES),"access_type":"offline","prompt":"consent","include_granted_scopes":"false","state":state,"code_challenge":challenge,"code_challenge_method":"S256"}
   return jsonify({"status":"ok","authorization_url":GOOGLE_AUTH+"?"+urllib.parse.urlencode(params),"purpose":"gmail_recruitment_draft","scopes":SCOPES,"expires_in_seconds":STATE_TTL}),200
  except Exception:return jsonify({"status":"indisponivel","mensagem":"OAuth Gmail de recrutamento não está configurado."}),503

 @bp.get("/api/v1/gmail/recruitment/oauth/callback")
 def oauth_callback():
  state=request.args.get("state",""); code=request.args.get("code","")
  if not re.fullmatch(r"[A-Za-z0-9_-]{40,128}",state) or not code or len(code)>4096:return jsonify({"status":"erro","mensagem":"Retorno OAuth inválido."}),400
  try:
   cid,secret,redirect_uri=_google_config(); state_hash=hashlib.sha256(state.encode()).hexdigest()
   with get_db_connection() as conn:
    with conn.cursor() as cur: cur.execute("SELECT pkce_verifier_ciphertext FROM public.kappa_read_gmail_recruitment_pkce_for_callback(%s)",(state_hash,)); row=cur.fetchone()
   if not row:return jsonify({"status":"erro","mensagem":"Estado OAuth expirado ou já utilizado."}),403
   verifier=_fernet().decrypt(bytes(row[0])).decode()
   data=_post_form(TOKEN_URL,{"code":code,"client_id":cid,"client_secret":secret,"redirect_uri":redirect_uri,"grant_type":"authorization_code","code_verifier":verifier})
   access=data.get("access_token"); refresh=data.get("refresh_token"); expires=data.get("expires_in"); scopes=data.get("scope","").split()
   if not isinstance(access,str) or not access or not isinstance(refresh,str) or not refresh or not isinstance(expires,int) or not 60<=expires<=86400 or sorted(scopes)!=SCOPES:
    _revoke_google_token(access)
    _revoke_google_token(refresh)
    return jsonify({"status":"erro","mensagem":"Google não concedeu exatamente os escopos necessários; conexão não salva."}),400
   profile=_google("GET",GMAIL_BASE+"/profile",access)
   account=profile.get("emailAddress")
   if not isinstance(account,str) or "@" not in account:
    _revoke_google_token(access)
    _revoke_google_token(refresh)
    return jsonify({"status":"erro","mensagem":"Perfil Gmail inválido."}),502
   connection_id=uuid.uuid4()
   with get_db_connection() as conn:
    with conn.cursor() as cur: cur.execute("SELECT public.kappa_complete_gmail_recruitment_oauth_for_state(%s,%s,%s,%s,%s,%s,%s)",(state_hash,connection_id,account,SCOPES,_fernet().encrypt(access.encode()),_fernet().encrypt(refresh.encode()),datetime.now(timezone.utc)+timedelta(seconds=expires))); ok=cur.fetchone()[0]
    conn.commit()
   if not ok:
    _revoke_google_token(access)
    _revoke_google_token(refresh)
    return jsonify({"status":"erro","mensagem":"Consentimento revogado ou vínculo indisponível; tokens Google descartados."}),403
   return jsonify({"status":"ok","connection_id":str(connection_id),"account":account,"scopes":SCOPES,"draft_only":True}),200
  except Exception:
   _revoke_google_token(locals().get("access"))
   _revoke_google_token(locals().get("refresh"))
   return jsonify({"status":"indisponivel","mensagem":"Não foi possível concluir a conexão Gmail. Verifique o estado antes de repetir."}),503

 def _is_mobile_oauth_state(state):
  return isinstance(state,str) and re.fullmatch(r"m1_[A-Za-z0-9_-]{40,128}",state) is not None

 def _oauth_callback_result(state,result,payload=None,http_status=200):
  if _is_mobile_oauth_state(state):
   # Only a fixed result flag crosses the app-link boundary; no OAuth material is exposed.
   return redirect("kappa://oauth/gmail-recruitment?result="+("connected" if result=="connected" else "error"),code=302)
  body=payload if isinstance(payload,dict) else {"status":"erro","mensagem":"Não foi possível concluir a conexão Gmail."}
  return jsonify(body),http_status

 @bp.get("/api/v1/gmail/recruitment/oauth/callback")
 def oauth_callback():
  state=request.args.get("state",""); code=request.args.get("code","")
  if request.args.get("error"):
   if _is_mobile_oauth_state(state): return _oauth_callback_result(state,"error")
   return jsonify({"status":"erro","mensagem":"Autorização Google não concluída."}),400
  if not re.fullmatch(r"[A-Za-z0-9_-]{40,128}",state) or not code or len(code)>4096:
   return jsonify({"status":"erro","mensagem":"Retorno OAuth inválido."}),400
  try:
   cid,secret,redirect_uri=_google_config(); state_hash=hashlib.sha256(state.encode()).hexdigest()
   with get_db_connection() as conn:
    with conn.cursor() as cur: cur.execute("SELECT pkce_verifier_ciphertext FROM public.kappa_read_gmail_recruitment_pkce_for_callback(%s)",(state_hash,)); row=cur.fetchone()
   if not row:return _oauth_callback_result(state,"error",{"status":"erro","mensagem":"Estado OAuth expirado ou já utilizado."},403)
   verifier=_fernet().decrypt(bytes(row[0])).decode()
   data=_post_form(TOKEN_URL,{"code":code,"client_id":cid,"client_secret":secret,"redirect_uri":redirect_uri,"grant_type":"authorization_code","code_verifier":verifier})
   access=data.get("access_token"); refresh=data.get("refresh_token"); expires=data.get("expires_in"); scopes=data.get("scope","").split()
   if not isinstance(access,str) or not access or not isinstance(refresh,str) or not refresh or not isinstance(expires,int) or not 60<=expires<=86400 or sorted(scopes)!=SCOPES:
    _revoke_google_token(access)
    _revoke_google_token(refresh)
    return _oauth_callback_result(state,"error",{"status":"erro","mensagem":"Google não concedeu exatamente os escopos necessários; conexão não salva."},400)
   profile=_google("GET",GMAIL_BASE+"/profile",access)
   account=profile.get("emailAddress")
   if not isinstance(account,str) or "@" not in account:
    _revoke_google_token(access)
    _revoke_google_token(refresh)
    return _oauth_callback_result(state,"error",{"status":"erro","mensagem":"Perfil Gmail inválido."},502)
   connection_id=uuid.uuid4()
   with get_db_connection() as conn:
    with conn.cursor() as cur: cur.execute("SELECT public.kappa_complete_gmail_recruitment_oauth_for_state(%s,%s,%s,%s,%s,%s,%s)",(state_hash,connection_id,account,SCOPES,_fernet().encrypt(access.encode()),_fernet().encrypt(refresh.encode()),datetime.now(timezone.utc)+timedelta(seconds=expires))); ok=cur.fetchone()[0]
    conn.commit()
   if not ok:
    _revoke_google_token(access)
    _revoke_google_token(refresh)
    return _oauth_callback_result(state,"error",{"status":"erro","mensagem":"Consentimento revogado ou vínculo indisponível; tokens Google descartados."},403)
   return _oauth_callback_result(state,"connected",{"status":"ok","connection_id":str(connection_id),"account":account,"scopes":SCOPES,"draft_only":True},200)
  except Exception:
   _revoke_google_token(locals().get("access"))
   _revoke_google_token(locals().get("refresh"))
   return _oauth_callback_result(state,"error",{"status":"indisponivel","mensagem":"Não foi possível concluir a conexão Gmail. Verifique o estado antes de repetir."},503)
 @bp.get("/api/v1/gmail/recruitment-messages")
 def recruitment_messages():
  _raw,digest,tenant,error=_auth()
  if error:return error
  try:
   row=_connection(digest,tenant,get_db_connection)
   if not row:return jsonify({"status":"erro","mensagem":"Conecte o Gmail de recrutamento primeiro."}),409
   token=_access_token(row,digest,tenant,get_db_connection)
   try: limit=int(request.args.get("limit","20"))
   except (ValueError,TypeError): return jsonify({"status":"erro","mensagem":"Limite de mensagens inválido."}),400
   if not 1<=limit<=20:return jsonify({"status":"erro","mensagem":"O limite deve estar entre 1 e 20."}),400
   params=urllib.parse.urlencode({"q":"newer_than:30d {entrevista interview recrutador recruiter seleção vaga hiring}","maxResults":limit})
   listing=_google("GET",GMAIL_BASE+"/messages?"+params,token)
   items=[]
   for entry in listing.get("messages",[])[:20]:
    msg=_google("GET",GMAIL_BASE+"/messages/"+urllib.parse.quote(entry["id"])+"?format=full",token)
    h=_headers(msg); sender=h.get("from",""); subject=h.get("subject","(sem assunto)")
    text=extract_message_text(msg); automated=_automated(sender,h); event=_event(subject+"\n"+text)
    items.append({"id":msg.get("id"),"thread_id":msg.get("threadId"),"subject":subject[:240],"from":sender[:320],
      "snippet":sanitize_document_text(msg.get("snippet","")).text[:500],"date":h.get("date"),
      "internet_message_id":h.get("message-id"),"reply_status":"NO_REPLY" if automated else "REPLYABLE",
      "triage":{"requires_human_review":True,"external_action_allowed":False,"categories":["entrevista"] if event else ["contato_recrutador"],"priority":"normal"},
      "process_details":{"stage":"entrevista" if event else "contato_inicial","event_date":event.get("date") if event else None,"event_time":event.get("time") if event else None,"summary":sanitize_document_text(text).text[:1200],"company":None,"role":None,"response_deadline":None,"location":None,"link":None,"vacancy_description":None},"reply_draft":None})
   return jsonify({"status":"ok","mode":"gmail_readonly_recruitment_triage","provider":"google_gmail","external_action_allowed":False,"server_persisted_message_content":False,"messages":items,"count":len(items),"max_results":20})
  except Exception:return jsonify({"status":"indisponivel","mensagem":"Não foi possível consultar mensagens de recrutamento."}),503

 @bp.post("/api/v1/gmail/create-reply-draft")
 def create_reply_draft():
  _raw,digest,tenant,error=_auth()
  if error:return error
  data=request.get_json(silent=True) if request.is_json else None
  if not isinstance(data,dict) or set(data)!={"message_id","reply_text"}:return jsonify({"status":"erro","mensagem":"Informe message_id e reply_text."}),400
  message_id=data.get("message_id"); reply=data.get("reply_text")
  if not isinstance(message_id,str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,160}",message_id) or not isinstance(reply,str) or not 1<=len(reply.strip())<=8000:return jsonify({"status":"erro","mensagem":"Dados do rascunho inválidos."}),400
  # Redact CPF, RG-like identifiers and phone numbers before creating a draft; preserve the recipient address.
  reply=_sanitize_reply(reply)
  try:
   row=_connection(digest,tenant,get_db_connection)
   if not row:return jsonify({"status":"erro","mensagem":"Conecte o Gmail de recrutamento primeiro."}),409
   token=_access_token(row,digest,tenant,get_db_connection)
   original=_google("GET",GMAIL_BASE+"/messages/"+urllib.parse.quote(message_id)+"?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Message-ID&metadataHeaders=References",token)
   h=_headers(original); recipient=h.get("from",""); subject=h.get("subject","")
   if not recipient or _automated(recipient,h):return jsonify({"status":"erro","mensagem":"Este remetente não aceita respostas."}),409
   email=EmailMessage(); email["To"]=recipient; email["Subject"]=subject if subject.lower().startswith("re:") else "Re: "+subject
   if h.get("message-id"):email["In-Reply-To"]=h["message-id"]
   if h.get("references"):email["References"]=h["references"]+" "+h.get("message-id","")
   email.set_content(reply)
   raw=base64.urlsafe_b64encode(email.as_bytes()).decode().rstrip("=")
   draft=_google("POST",GMAIL_BASE+"/drafts",token,json.dumps({"message":{"raw":raw,"threadId":original.get("threadId")}}).encode())
   return jsonify({"status":"ok","draft_id":draft.get("id"),"thread_id":original.get("threadId"),"created":True,"sent":False,"requires_manual_review":True}),201
  except Exception:return jsonify({"status":"indisponivel","mensagem":"Não foi possível criar o rascunho Gmail."}),503

 return bp
