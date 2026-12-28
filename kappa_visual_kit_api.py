"""Generate text-free executive visual-kit backgrounds with one AdMob SSV credit per image."""
import base64, hashlib, json, os, urllib.parse, urllib.request, uuid
from flask import Blueprint, jsonify, request
import identity_core
from decimal import Decimal
from kappa_telemetry_api import record_cost_event
from urllib.request import HTTPRedirectHandler, build_opener

IMAGE_ENDPOINT="https://generativelanguage.googleapis.com/v1beta/models/imagen-3.0-generate-002:predict"
SCENARIOS=("minimal executive office with warm daylight","modern logistics distribution center with clean architectural lines","abstract premium graphite and silver geometric workspace","minimal professional desk with neutral materials","modern urban business district with soft natural light")

class _NoRedirect(HTTPRedirectHandler):
 def redirect_request(self, req, fp, code, msg, headers, newurl):
  return None

def create_visual_kit_blueprint(get_db_connection):
 bp=Blueprint("visual_kit",__name__)
 @bp.post("/api/v1/ai/visual-kit/generate")
 def generate():
  auth=request.headers.get("Authorization",""); scheme,sep,token=auth.partition(" ")
  if not sep or scheme.lower()!="bearer" or not token or token.strip()!=token:return jsonify({"status":"erro","mensagem":"Autenticação necessária."}),401
  try: tenant=str(uuid.UUID(request.headers.get("X-Tenant-ID","")))
  except (ValueError,TypeError): return jsonify({"status":"erro","mensagem":"Tenant inválido."}),400
  try: digest=identity_core.hash_session_token(token)
  except Exception:return jsonify({"status":"erro","mensagem":"Sessão inválida."}),401
  data=request.get_json(silent=True) if request.is_json else None
  if not isinstance(data,dict) or set(data)-{"client_request_id","count"}:return jsonify({"status":"erro","mensagem":"Informe client_request_id e count."}),400
  try:
   request_id=uuid.UUID(str(data.get("client_request_id"))); count=data.get("count",5)
   if isinstance(count,bool) or not isinstance(count,int) or not 1<=count<=5:raise ValueError()
  except (ValueError,TypeError):return jsonify({"status":"erro","mensagem":"Solicitação visual inválida."}),400
  api_key=os.environ.get("GEMINI_IMAGE_API_KEY") or os.environ.get("GEMINI_API_KEY_PAID","")
  if not api_key:return jsonify({"status":"indisponivel","mensagem":"Provedor de imagem não configurado."}),503
  outputs=[]
  for index,prompt in enumerate(SCENARIOS[:count]):
   credit_id=uuid.uuid5(request_id,"kappa-visual-kit-"+str(index))
   try:
    with get_db_connection() as conn:
     with conn.cursor() as cur:
      cur.execute("SELECT debited,balance,reason FROM public.kappa_debit_paid_ai_credit_for_session(%s,%s,%s,%s)",(digest,tenant,credit_id,1)); debit=cur.fetchone()
     conn.commit()
    if not debit or not debit[0] or debit[2]!="debited":
     return jsonify({"status":"erro","mensagem":"Créditos SSV insuficientes para concluir o kit.","generated":outputs,"required_credits":count,"charged_credits":len(outputs)}),402
    payload={"instances":[{"prompt":"Create a photorealistic 4:5 vertical background image for a professional career and executive LinkedIn infographic. Scene: "+prompt+". Absolutely no text, letters, numbers, logos, brands, watermarks, signatures, UI, posters or signage. Leave calm negative space for local overlay composition. High-quality natural lighting, premium restrained palette, realistic materials."}],"parameters":{"sampleCount":1,"aspectRatio":"3:4","personGeneration":"dont_allow"}}
    req=urllib.request.Request(IMAGE_ENDPOINT+"?key="+urllib.parse.quote(api_key),data=json.dumps(payload).encode(),headers={"Content-Type":"application/json"},method="POST")
    with build_opener(_NoRedirect()).open(req,timeout=90) as res: response=json.loads(res.read(8*1024*1024).decode())
    encoded=response["predictions"][0]["bytesBase64Encoded"]
    raw=base64.b64decode(encoded,validate=True)
    if not raw.startswith(b"\x89PNG\r\n\x1a\n") or len(raw)>8*1024*1024:raise ValueError("invalid_image_output")
    outputs.append({"index":index,"scenario":prompt,"mime_type":"image/png","image_base64":encoded,"credit_request_id":str(credit_id)})
    try:
     record_cost_event(get_db_connection,tenant,digest,"visual_kit",0,0,1,Decimal(os.environ.get("KAPPA_IMAGEN_COST_PER_IMAGE_BRL","0")))
    except Exception:
     pass
   except Exception:
    try:
     with get_db_connection() as conn:
      with conn.cursor() as cur:cur.execute("SELECT refunded,balance,reason FROM public.kappa_refund_paid_ai_credit_for_session(%s,%s,%s,%s)",(digest,tenant,credit_id,1))
      conn.commit()
    except Exception:pass
    return jsonify({"status":"indisponivel","mensagem":"Geração interrompida; créditos das imagens não concluídas foram encaminhados para estorno.","generated":outputs,"charged_credits":len(outputs)}),503
  return jsonify({"status":"ok","generated":outputs,"charged_credits":len(outputs),"stored":False,"local_composition_required":True}),200
 return bp
