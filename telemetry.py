"""Aggregate, public network telemetry only. No individual hosts or attack events."""
import datetime as dt, math, os, re, urllib.request, xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import engine, atlas5
SOURCES={
 'layer3':('Cloudflare Radar · network layer','https://developers.cloudflare.com/api/radar/attacks/layer3/top/methods/attacks/'),
 'layer7':('Cloudflare Radar · application layer','https://developers.cloudflare.com/api/radar/attacks/layer7/top/methods/attacks/'),
 'dshield':('SANS ISC / DShield','https://isc.sans.edu/api/')}

def cloudflare(get,layer,token):
 payload=get(f'https://api.cloudflare.com/client/v4/radar/attacks/{layer}/top/attacks?dateRange=1d&limit=30&format=JSON',token)
 if payload.get('success') is not True:raise ValueError('Radar response not successful')
 result=payload['result']; rows=result['top_0']; meta=result['meta']
 if not isinstance(rows,list) or not isinstance(meta,dict):raise ValueError('Unexpected Radar schema')
 if meta.get('normalization')!='PERCENTAGE':raise ValueError('Expected percentage normalization')
 pairs=[];unmapped=0
 for r in rows:
  a=r.get('originCountryAlpha2');b=r.get('targetCountryAlpha2')
  try:v=float(r.get('value'))
  except (ValueError,TypeError):unmapped+=1;continue
  if not (isinstance(a,str) and re.fullmatch('[A-Z]{2}',a) and isinstance(b,str) and re.fullmatch('[A-Z]{2}',b) and math.isfinite(v) and 0<=v<=100):unmapped+=1;continue
  pairs.append({'originCountryAlpha2':a,'targetCountryAlpha2':b,'value':v})
 return dict(pairs=pairs,unmapped=unmapped,returned=len(rows),window=meta.get('dateRange',[]),provider_updated=meta.get('lastUpdated'),unit='percentage of provider-reported layer attack activity')

def parse_dshield(xml):
 root=ET.fromstring(xml)
 if root.tag!='dailysummary':raise ValueError('Unexpected DShield schema')
 rows=[]
 for r in root.findall('daily'):
  try:
   day=dt.date.fromisoformat(r.findtext('date','').strip()).isoformat()
   counts={k:int(r.findtext(k,'').strip().replace(',','')) for k in ('sources','targets','reports')}
   if any(v<0 for v in counts.values()):raise ValueError('Negative count')
  except (ValueError,AttributeError):raise ValueError('Invalid DShield daily record')
  rows.append(dict(date=day,**counts))
 if not rows:raise ValueError('No daily summaries returned')
 return dict(days=sorted({r['date']:r for r in rows}.values(),key=lambda r:r['date']),unit='reported packets and distinct addresses per day')

def dshield():
 end=dt.datetime.now(dt.timezone.utc).date()-dt.timedelta(days=1);start=end-dt.timedelta(days=13)
 url=f'https://isc.sans.edu/api/dailysummary/{start}/{end}'
 req=urllib.request.Request(url,headers={'User-Agent':'CyberAtlas/4.0 (public aggregate research)','Accept':'application/xml'})
 with urllib.request.urlopen(req,timeout=25) as r:xml=r.read(1000000)
 return parse_dshield(xml)

def snapshot(dbpath):
 with closing(engine.open_db(dbpath)) as db:
  return {k:dict(engine.meta(db,'telemetry:'+k,{'status':'not configured' if k.startswith('layer') and not os.environ.get('CLOUDFLARE_API_TOKEN') else 'waiting','fetched':None}),source=name,url=url) for k,(name,url) in SOURCES.items()}

def run_source(dbpath,key,fn):
 with closing(engine.open_db(dbpath)) as db:
  old=engine.meta(db,'telemetry:'+key,{})
 try:
  data=fn(); result=dict(data,status='connected',fetched=engine.now(),checked=engine.now())
 except Exception as exc:
  result=dict(old,status='stale' if old.get('fetched') else 'unavailable',checked=engine.now(),error=type(exc).__name__)
 with closing(engine.open_db(dbpath)) as db,db:
  engine.putmeta(db,'telemetry:'+key,result)
  atlas5.record_sample(db,key,result)
 return result

def refresh(dbpath,get):
 # Initialize SQLite before concurrent connections attempt WAL mode.
 with closing(engine.open_db(dbpath)):pass
 token=os.environ.get('CLOUDFLARE_API_TOKEN')
 with ThreadPoolExecutor(3) as pool:
  jobs=[pool.submit(run_source,dbpath,'dshield',dshield)]
  if token:
   jobs.extend(pool.submit(run_source,dbpath,k,lambda k=k:cloudflare(get,k,token)) for k in ('layer3','layer7'))
  else:
   with closing(engine.open_db(dbpath)) as db,db:
    for k in ('layer3','layer7'):
     old=engine.meta(db,'telemetry:'+k,{})
     engine.putmeta(db,'telemetry:'+k,dict(old,status='not configured',checked=engine.now()))
  for job in jobs:job.result()
