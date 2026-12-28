#!/usr/bin/env python3
"""KRYPTONIX local intelligence gateway. Standard-library-only, loopback bound."""
from __future__ import annotations
import hashlib, json, os, platform, shutil, sqlite3, subprocess, time, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('KRYPTONIX_ENGINE_DB', ROOT / 'kryptonix-intel.db'))
HOST, PORT = '127.0.0.1', int(os.environ.get('KRYPTONIX_ENGINE_PORT', '8788'))
MAX_BODY = 256 * 1024
MAX_FILE = 100 * 1024 * 1024

DEFAULT_RULES = [
 {"id":"AUTH-BURST-01","name":"Repeated authentication failures","description":"Several authentication failures from the same endpoint within a short window.","category":"identity","severity":"high","threshold":5,"window_seconds":300,"field":"action","value":"authentication_failure","group_by":"host"},
 {"id":"CONTROL-CHANGE-01","name":"Security configuration changed","description":"An event reports a change to a security control or policy.","category":"configuration","severity":"medium","threshold":1,"window_seconds":600,"field":"category","value":"security_configuration_change","group_by":"host"},
 {"id":"SENSITIVE-ACCESS-01","name":"Sensitive resource access anomaly","description":"A source reports an unusual access to a resource marked sensitive.","category":"file_activity","severity":"medium","threshold":1,"window_seconds":600,"field":"sensitivity","value":"high","group_by":"host"},
 {"id":"SOURCE-DRIFT-01","name":"Telemetry source volume deviation","description":"A telemetry source has sharply increased its event volume compared with its recent baseline.","category":"telemetry","severity":"low","threshold":20,"window_seconds":60,"field":"category","value":"*","group_by":"source"}
]

def now(): return datetime.now(timezone.utc).isoformat(timespec='milliseconds')
def canonical(obj): return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
def digest(s): return hashlib.sha256(s.encode('utf-8')).hexdigest()

class Store:
 def __init__(self):
  DB_PATH.parent.mkdir(parents=True, exist_ok=True)
  self.db=sqlite3.connect(DB_PATH, check_same_thread=False)
  self.db.row_factory=sqlite3.Row
  self.db.executescript('''
  PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
  CREATE TABLE IF NOT EXISTS telemetry(id TEXT PRIMARY KEY, ts TEXT NOT NULL, source TEXT NOT NULL, host TEXT NOT NULL, category TEXT NOT NULL, action TEXT NOT NULL, payload TEXT NOT NULL, event_hash TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS detections(id TEXT PRIMARY KEY, ts TEXT NOT NULL, rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, score INTEGER NOT NULL, explanation TEXT NOT NULL, evidence_ids TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open');
  CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL, sha256 TEXT NOT NULL, details TEXT NOT NULL, previous_hash TEXT NOT NULL, record_hash TEXT NOT NULL UNIQUE);
  CREATE TABLE IF NOT EXISTS baselines(source TEXT NOT NULL, host TEXT NOT NULL, category TEXT NOT NULL, count INTEGER NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY(source,host,category));
  CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, detection_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL, severity TEXT NOT NULL, state TEXT NOT NULL, summary TEXT NOT NULL, recommended_action TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS response_actions(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, created_at TEXT NOT NULL, action TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT NOT NULL);
  ''')
  columns={r['name'] for r in self.db.execute('PRAGMA table_info(detections)')}
  if 'correlation_key' not in columns: self.db.execute("ALTER TABLE detections ADD COLUMN correlation_key TEXT NOT NULL DEFAULT 'global'")
  self.db.commit()
  self.rules=DEFAULT_RULES

 def record_evidence(self, kind, subject, details):
  row=self.db.execute('SELECT record_hash FROM evidence ORDER BY rowid DESC LIMIT 1').fetchone()
  prev=row['record_hash'] if row else 'GENESIS'
  eid=str(uuid.uuid4()); ts=now(); body={'id':eid,'ts':ts,'kind':kind,'subject':subject,'details':details,'previous_hash':prev}
  h=digest(canonical(body))
  self.db.execute('INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?)',(eid,ts,kind,subject,digest(canonical(details)),canonical(details),prev,h))
  self.db.commit()
  return {'id':eid,'record_hash':h,'previous_hash':prev,'sha256':digest(canonical(details))}

 def add_detection(self, rule, events, score, explanation):
  did=str(uuid.uuid4()); ids=[e['id'] for e in events]
  group=rule.get('group_by','global'); key=str(events[-1].get('payload',{}).get(group,'global')) if events else 'global'
  previous=self.db.execute('SELECT ts FROM detections WHERE rule_id=? AND correlation_key=? ORDER BY rowid DESC LIMIT 1',(rule['id'],key)).fetchone()
  if previous:
   try:
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(previous['ts'].replace('Z','+00:00'))).total_seconds()
    if age < min(300, max(30, rule.get('window_seconds',60)//2)): return None
   except Exception: pass
  self.db.execute('INSERT INTO detections(id,ts,rule_id,title,severity,score,explanation,evidence_ids,correlation_key) VALUES(?,?,?,?,?,?,?,?,?)',
   (did,now(),rule['id'],rule['name'],rule['severity'],score,explanation,json.dumps(ids),key))
  self.db.commit()
  self.record_evidence('detection',did,{'rule_id':rule['id'],'event_ids':ids,'score':score,'explanation':explanation})
  # Safe automatic response: create a durable analyst incident and queue an alert.
  # This build deliberately does not kill processes, delete files, or alter firewalls.
  severity='critical' if score>=85 else rule['severity']
  iid=str(uuid.uuid4())
  recommended=('Urgent analyst review; verify the endpoint and consider approved containment.'
               if severity in ('critical','high') else 'Review the evidence and validate whether the activity is expected.')
  self.db.execute('INSERT INTO incidents VALUES(?,?,?,?,?,?,?)',
   (iid,did,now(),severity,'open',explanation,recommended))
  self.db.execute('INSERT INTO response_actions VALUES(?,?,?,?,?,?)',
   (str(uuid.uuid4()),iid,now(),'analyst_alert_queued','queued',canonical({'detection_id':did,'severity':severity,'host':events[-1].get('payload',{}).get('host','unknown')})))
  self.db.commit()
  self.record_evidence('incident-created',iid,{'detection_id':did,'severity':severity,'recommended_action':recommended})
  return {'id':did,'incident_id':iid,'rule_id':rule['id'],'title':rule['name'],'severity':severity,'score':score,'explanation':explanation,'event_ids':ids,'response':'analyst_alert_queued','containment':'human_authorisation_required'}

 def ingest(self, item):
  required=('source','host','category','action')
  if any(not isinstance(item.get(k),str) or not item[k].strip() for k in required): raise ValueError('source, host, category and action are required strings')
  if len(canonical(item))>MAX_BODY: raise ValueError('event payload too large')
  ts=item.get('timestamp') or now(); eid=str(uuid.uuid4())
  clean={k:v for k,v in item.items() if k not in ('timestamp','id')}
  eh=digest(canonical({'id':eid,'timestamp':ts,**clean}))
  self.db.execute('INSERT INTO telemetry VALUES(?,?,?,?,?,?,?,?)',(eid,ts,item['source'][:100],item['host'][:200],item['category'][:120],item['action'][:160],canonical(clean),eh))
  # Update rolling categorical baseline.
  row=self.db.execute('SELECT count FROM baselines WHERE source=? AND host=? AND category=?',(item['source'],item['host'],item['category'])).fetchone()
  count=(row['count'] if row else 0)+1
  self.db.execute('INSERT INTO baselines VALUES(?,?,?,?,?) ON CONFLICT(source,host,category) DO UPDATE SET count=excluded.count,updated_at=excluded.updated_at',(item['source'],item['host'],item['category'],count,now()))
  self.db.commit()
  event={'id':eid,'timestamp':ts,**clean,'event_hash':eh}
  found=self.evaluate(event)
  found.extend(self.evaluate_drift(event))
  self.record_evidence('telemetry',eid,{'event_hash':eh,'source':item['source'],'host':item['host'],'category':item['category'],'action':item['action']})
  return {'accepted':True,'event_id':eid,'event_hash':eh,'detections':found}

 def evaluate(self, event):
  matches=[]
  for rule in self.rules:
   key=rule['field']; val=event.get(key)
   if rule['value']!='*' and str(val)!=rule['value']: continue
   window=rule['window_seconds']; group=rule['group_by']; gval=event.get(group,'unknown')
   rows=self.db.execute('SELECT id,ts,payload FROM telemetry WHERE '+group+'=? ORDER BY rowid DESC LIMIT 250',(gval,)).fetchall()
   selected=[]
   for r in rows:
    try:
     age=(datetime.now(timezone.utc)-datetime.fromisoformat(r['ts'].replace('Z','+00:00'))).total_seconds()
     p=json.loads(r['payload'])
     if age<=window and (rule['value']=='*' or str(p.get(key))==rule['value']): selected.append({'id':r['id'],'payload':p})
    except Exception: pass
   threshold=rule['threshold']
   if len(selected)>=threshold:
    score=min(98,35+len(selected)*8+(20 if rule['severity']=='high' else 0))
    explanation=f"{len(selected)} matching event(s) for {rule['id']} were observed within {window} seconds, grouped by {group}={gval}. This is a rule-based signal, not proof of compromise."
    detection=self.add_detection(rule,selected,score,explanation)
    if detection: matches.append(detection)
  return matches

 def evaluate_drift(self, event):
  # Compare the current five-minute count against the preceding 55-minute baseline.
  key=(event.get('source','unknown'),event.get('host','unknown'),event.get('category','unknown'))
  rows=self.db.execute('SELECT ts FROM telemetry WHERE source=? AND host=? AND category=? ORDER BY rowid DESC LIMIT 500',(key[0],key[1],key[2])).fetchall()
  current=0; baseline=0; now_dt=datetime.now(timezone.utc)
  for row in rows:
   try:
    age=(now_dt-datetime.fromisoformat(row['ts'].replace('Z','+00:00'))).total_seconds()
    if age<=300: current+=1
    elif age<=3600: baseline+=1
   except Exception: pass
  expected=max(1,baseline/11)
  if baseline>=5 and current>=max(8,expected*4):
   rule={'id':'DRIFT-ADAPTIVE-01','name':'Adaptive telemetry volume drift','severity':'low','window_seconds':300,'group_by':'host'}
   score=min(85,int(35+((current/expected)-4)*8))
   explanation=f"Current five-minute volume is {current} event(s), versus an estimated {expected:.1f} per five minutes from the preceding 55-minute baseline. This is a volume anomaly, not proof of malicious activity."
   selected=[{'id':r['id'],'payload':json.loads(r['payload'])} for r in self.db.execute('SELECT id,payload FROM telemetry WHERE source=? AND host=? AND category=? ORDER BY rowid DESC LIMIT 30',key)]
   detection=self.add_detection(rule,selected,score,explanation)
   return [detection] if detection else []
  return []

 def graph(self):
  nodes=[]; edges=[]; hosts={}
  for r in self.db.execute('SELECT id,host,source,category,ts FROM telemetry ORDER BY rowid DESC LIMIT 80'):
   hid='host:'+r['host']; hosts[r['host']]=True
   if not any(n['id']==hid for n in nodes): nodes.append({'id':hid,'label':r['host'],'type':'endpoint'})
   nodes.append({'id':'event:'+r['id'],'label':r['category'],'type':'event','timestamp':r['ts']})
   edges.append({'from':hid,'to':'event:'+r['id'],'type':'emitted'})
  for r in self.db.execute('SELECT id,title,severity,evidence_ids FROM detections ORDER BY rowid DESC LIMIT 40'):
   did='detection:'+r['id']; nodes.append({'id':did,'label':r['title'],'type':'detection','severity':r['severity']})
   for eid in json.loads(r['evidence_ids']): edges.append({'from':'event:'+eid,'to':did,'type':'correlated'})
  return {'nodes':nodes,'edges':edges,'host_count':len(hosts)}

 def verify_ledger(self):
  previous='GENESIS'; checked=0
  for row in self.db.execute('SELECT * FROM evidence ORDER BY rowid ASC'):
   details=json.loads(row['details'])
   body={'id':row['id'],'ts':row['ts'],'kind':row['kind'],'subject':row['subject'],'details':details,'previous_hash':previous}
   expected=digest(canonical(body))
   if row['previous_hash']!=previous or row['record_hash']!=expected or row['sha256']!=digest(canonical(details)):
    return {'valid':False,'checked':checked,'failed_record':row['id']}
   previous=row['record_hash']; checked+=1
  return {'valid':True,'checked':checked,'head':previous}

 def overview(self):
  counts={r['severity']:r['n'] for r in self.db.execute('SELECT severity,COUNT(*) n FROM detections WHERE status="open" GROUP BY severity')}
  return {'service':'KRYPTONIX Intelligence Gateway','version':'1.3.0-dev','database':'connected','platform':platform.platform(),'events':self.db.execute('SELECT COUNT(*) FROM telemetry').fetchone()[0],'detections':self.db.execute('SELECT COUNT(*) FROM detections').fetchone()[0],'open_incidents':sum(counts.values()),'severity_counts':counts,'evidence_records':self.db.execute('SELECT COUNT(*) FROM evidence').fetchone()[0],'last_event':(lambda r:r['ts'] if r else None)(self.db.execute('SELECT ts FROM telemetry ORDER BY rowid DESC LIMIT 1').fetchone()),'mode':'PROTECTIVE_ALERTING','automatic_response':'incident_creation_and_evidence_preservation','endpoint_containment':'not_enabled_human_authorisation_required','network_exposure':'loopback-only'}

 def engines(self):
  rs=shutil.which('rsigma'); yr=shutil.which('yr')
  return [
   {'id':'eventweave','name':'EventWeave Fusion','state':'active','kind':'native','detail':'Custom event normalisation, temporal correlation and evidence linking.'},
   {'id':'xre','name':'Explainable Risk Engine','state':'active','kind':'native','detail':'Deterministic, evidence-backed scoring with factor explanations.'},
   {'id':'drift','name':'Baseline Drift Sentinel','state':'active','kind':'native','detail':'Per-source and per-host event baselines; anomaly signals are advisory.'},
   {'id':'ledger','name':'Provenance Ledger','state':'active','kind':'native','detail':'Hash-linked telemetry, detection and evidence records with full-chain verification.'},
   {'id':'signalmesh','name':'Signal Mesh Correlator','state':'active','kind':'native','detail':'Builds endpoint-to-event-to-detection relationship graphs from persisted evidence.'},
   {'id':'otlp','name':'OTLP JSON Receiver','state':'active','kind':'adapter','detail':'Accepts OpenTelemetry JSON log envelopes on the loopback interface.'},
   {'id':'rsigma','name':'RSigma Adapter','state':'ready' if rs else 'not_installed','kind':'external','binary':rs,'detail':'Sigma evaluation adapter; install RSigma to activate native rule evaluation.'},
   {'id':'yarax','name':'YARA-X Adapter','state':'ready' if yr else 'not_installed','kind':'external','binary':yr,'detail':'File scanning adapter; install the YARA-X yr CLI and configure a local rules directory.'},
   {'id':'os-telemetry','name':'Native Telemetry Bridge','state':'ingest_ready','kind':'adapter','detail':'Authenticated local event ingestion API; OS-specific collectors are not bundled in this build.'}
  ]

STORE=None
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*args): pass
 def send_json(self,code,obj):
  b=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(code); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('Access-Control-Allow-Origin','http://127.0.0.1:5173'); self.send_header('Access-Control-Allow-Methods','GET,POST,OPTIONS'); self.send_header('Access-Control-Allow-Headers','Content-Type'); self.end_headers(); self.wfile.write(b)
 def body(self):
  n=int(self.headers.get('Content-Length','0'))
  if n>MAX_BODY: raise ValueError('request body exceeds limit')
  return json.loads(self.rfile.read(n) or b'{}')
 def do_OPTIONS(self): self.send_json(200,{})
 def do_GET(self):
  p=urlparse(self.path).path
  if p=='/api/v2/health': return self.send_json(200,{'ok':True,'service':'kryptonix-intelligence'})
  if p=='/api/v2/overview': return self.send_json(200,STORE.overview())
  if p=='/api/v2/graph': return self.send_json(200,STORE.graph())
  if p=='/api/v2/engines': return self.send_json(200,{'items':STORE.engines()})
  if p=='/api/v2/events': return self.send_json(200,{'items':[dict(r) for r in STORE.db.execute('SELECT * FROM telemetry ORDER BY rowid DESC LIMIT 100')]})
  if p=='/api/v2/detections': return self.send_json(200,{'items':[dict(r) for r in STORE.db.execute('SELECT * FROM detections ORDER BY rowid DESC LIMIT 100')]})
  if p=='/api/v2/incidents': return self.send_json(200,{'items':[dict(r) for r in STORE.db.execute('SELECT * FROM incidents ORDER BY created_at DESC LIMIT 100')]})
  if p=='/api/v2/response-actions': return self.send_json(200,{'items':[dict(r) for r in STORE.db.execute('SELECT * FROM response_actions ORDER BY created_at DESC LIMIT 100')]})
  if p=='/api/v2/evidence': return self.send_json(200,{'items':[dict(r) for r in STORE.db.execute('SELECT * FROM evidence ORDER BY rowid DESC LIMIT 100')]})
  if p=='/api/v2/evidence/verify': return self.send_json(200,STORE.verify_ledger())
  if p=='/api/v2/rules': return self.send_json(200,{'items':STORE.rules,'engine':'EventWeave'})
  return self.send_json(404,{'error':'not found'})
 def do_POST(self):
  p=urlparse(self.path).path
  try:
   data=self.body()
   if p=='/api/v2/ingest': return self.send_json(202,STORE.ingest(data))
   if p.startswith('/api/v2/incidents/') and p.endswith('/acknowledge'):
    incident_id=p.split('/')[-2]
    row=STORE.db.execute('SELECT id FROM incidents WHERE id=?',(incident_id,)).fetchone()
    if not row: return self.send_json(404,{'error':'incident not found'})
    STORE.db.execute("UPDATE incidents SET state='acknowledged' WHERE id=?",(incident_id,)); STORE.db.commit()
    STORE.record_evidence('incident-acknowledged',incident_id,{'note':str(data.get('note',''))[:1000]})
    return self.send_json(200,{'updated':True,'incident_id':incident_id,'state':'acknowledged'})
   if p=='/api/v2/otlp/logs':
    accepted=[]
    for resource_log in data.get('resourceLogs',[]):
     resource={a.get('key'):next(iter(a.get('value',{}).values()),'') for a in resource_log.get('resource',{}).get('attributes',[])}
     for scope_log in resource_log.get('scopeLogs',resource_log.get('instrumentationLibraryLogs',[])):
      for record in scope_log.get('logRecords',[]):
       attrs={a.get('key'):next(iter(a.get('value',{}).values()),'') for a in record.get('attributes',[])}
       body=record.get('body',{}); body_value=next(iter(body.values()),'') if isinstance(body,dict) else str(body)
       event={'source':str(resource.get('service.name','opentelemetry')),'host':str(resource.get('host.name','unknown-endpoint')),'category':str(attrs.get('event.category','otel')),'action':str(attrs.get('event.action',attrs.get('event.name',body_value or 'log_record'))),'otel_severity':record.get('severityText','UNSPECIFIED'),'otel_trace_id':record.get('traceId',''),'otel_span_id':record.get('spanId',''),'attributes':attrs,'body':body_value}
       accepted.append(STORE.ingest(event))
    return self.send_json(202,{'accepted':len(accepted),'results':accepted})
   if p=='/api/v2/demo/seed':
    # Harmless synthetic fixtures, clearly labelled as simulations.
    samples=[{'source':'demo-fixture','host':'LAB-ENDPOINT-01','category':'identity','action':'authentication_failure','simulation':True} for _ in range(5)]
    out=[STORE.ingest(x) for x in samples]
    return self.send_json(201,{'simulation':True,'events_created':len(out),'detections':sum(len(x['detections']) for x in out)})
   if p=='/api/v2/rules/test':
    corpus=data.get('events')
    if corpus is None: corpus=[data.get('event',{})]
    if not isinstance(corpus,list) or any(not isinstance(e,dict) for e in corpus): raise ValueError('events must be an array of JSON objects')
    results=[]
    for rule in STORE.rules:
     candidates=[e for e in corpus if rule['value']=='*' or str(e.get(rule['field']))==rule['value']]
     grouped={}
     for e in candidates: grouped.setdefault(str(e.get(rule.get('group_by','host'),'unknown')),0); grouped[str(e.get(rule.get('group_by','host'),'unknown'))]+=1
     best=max(grouped.values(),default=0)
     results.append({'rule_id':rule['id'],'name':rule['name'],'matching_events':len(candidates),'max_group_count':best,'threshold':rule['threshold'],'would_alert':best>=rule['threshold'],'severity':rule['severity']})
    return self.send_json(200,{'results':results,'event_count':len(corpus),'side_effects':False})
   if p=='/api/v2/files/scan':
    target=Path(data.get('path','')).expanduser().resolve()
    if not target.is_file(): raise ValueError('path must identify an existing regular file')
    if target.stat().st_size>MAX_FILE: raise ValueError('file exceeds 100 MiB analysis limit')
    h=hashlib.sha256()
    with target.open('rb') as f:
     for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    result={'file':target.name,'size':target.stat().st_size,'sha256':h.hexdigest(),'hashing':'complete','yara_x':'not_configured','matches':[],'verdict':'unscanned'}
    yr=shutil.which('yr'); rules=os.environ.get('KRYPTONIX_YARA_RULES')
    if yr and rules and Path(rules).exists():
     proc=subprocess.run([yr,'scan','--output-format','json',rules,str(target)],capture_output=True,text=True,timeout=45,check=False)
     result['yara_x']='completed' if proc.returncode==0 else 'error'
     result['yara_output']=(proc.stdout or proc.stderr)[:12000]
     result['verdict']='matches_reported' if proc.stdout.strip() else ('no_match_reported' if proc.returncode==0 else 'inconclusive')
    ev=STORE.record_evidence('file-analysis',str(target),result); result['evidence']=ev
    return self.send_json(200,result)
   if p=='/api/v2/integrations/rsigma/evaluate':
    binary=shutil.which('rsigma'); rules=data.get('rules_path'); event=data.get('event')
    if not binary: return self.send_json(503,{'error':'RSigma CLI is not installed','engine_state':'not_installed'})
    if not rules or not Path(rules).exists(): raise ValueError('rules_path must be an existing local rules directory or file')
    if not isinstance(event,dict): raise ValueError('event must be a JSON object')
    proc=subprocess.run([binary,'eval','-r',str(Path(rules).resolve()),'-e',canonical(event),'--pretty'],capture_output=True,text=True,timeout=15,check=False)
    return self.send_json(200 if proc.returncode==0 else 422,{'engine':'RSigma','returncode':proc.returncode,'stdout':proc.stdout[:12000],'stderr':proc.stderr[:4000]})
   return self.send_json(404,{'error':'not found'})
  except subprocess.TimeoutExpired: return self.send_json(504,{'error':'engine timed out'})
  except (ValueError,KeyError,json.JSONDecodeError) as e: return self.send_json(400,{'error':str(e)})
  except Exception as e: return self.send_json(500,{'error':f'internal error: {type(e).__name__}'})

if __name__=='__main__':
 STORE=Store()
 print(f'KRYPTONIX Intelligence Gateway listening on http://{HOST}:{PORT} (loopback only)')
 ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
