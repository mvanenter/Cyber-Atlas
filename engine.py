"""Public disclosure archive. SQLite upserts, durable checkpoints, independent feed health."""
import sqlite3,json,datetime,hashlib,re,time,os,urllib.request,urllib.parse,urllib.error
from pathlib import Path
from contextlib import closing
from email.utils import parsedate_to_datetime
import xml.etree.ElementTree as ET
UTC=datetime.timezone.utc
SOURCES={'Incident Details':'https://www.incidentdetails.com/en/data','Ransomware.live':'https://www.ransomware.live/','CISA KEV':'https://www.cisa.gov/known-exploited-vulnerabilities-catalog','CERT-EU':'https://cert.europa.eu/publications/security-advisories/','UK NCSC':'https://www.ncsc.gov.uk/section/keep-up-to-date/all-updates','NZ NCSC':'https://www.ncsc.govt.nz/','ACSC Australia':'https://www.cyber.gov.au/'}
BASE='https://www.incidentdetails.com/api/v1/'
def now():return datetime.datetime.now(UTC).isoformat()
def date(v):
 try:return datetime.date.fromisoformat(str(v)[:10]).isoformat()
 except (ValueError,TypeError):return ''
def digest(*v):return hashlib.sha256('|'.join(map(str,v)).encode()).hexdigest()[:24]
def open_db(path):
 db=sqlite3.connect(path,timeout=30);db.execute('PRAGMA journal_mode=WAL');db.executescript('''CREATE TABLE IF NOT EXISTS records(source TEXT,id TEXT,kind TEXT,day TEXT,body TEXT,PRIMARY KEY(source,id)); CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT); CREATE INDEX IF NOT EXISTS records_kind_day ON records(kind,day);''');return db
def meta(db,key,default=None):
 r=db.execute('SELECT value FROM meta WHERE key=?',(key,)).fetchone();return json.loads(r[0]) if r else default
def putmeta(db,key,value):db.execute('INSERT OR REPLACE INTO meta VALUES (?,?)',(key,json.dumps(value)))
def upsert(db,source,kind,r):
 if not r.get('id'):raise ValueError('Missing source ID')
 db.execute('INSERT OR REPLACE INTO records VALUES (?,?,?,?,?)',(source,r['id'],kind,date(r.get('disclosed')),json.dumps(r,ensure_ascii=False)))
def read_rows(db,kind):return [json.loads(r[0]) for r in db.execute('SELECT body FROM records WHERE kind=? ORDER BY day DESC,id',(kind,))]
def health(db,source,status,detail=''):
 old=meta(db,'health:'+source,{});count=db.execute('SELECT count(*) FROM records WHERE source=?',(source,)).fetchone()[0];putmeta(db,'health:'+source,dict(source=source,url=SOURCES[source],status=status,detail=detail,checked=now(),last_success=now() if status in ('connected','backfilling') else old.get('last_success'),records=count))
def query(get,path,**params):return get(BASE+path+'?'+urllib.parse.urlencode(params))
def _load_changes(db,get,normalize):
 # Fast recent coverage on first run; durable changes cursor for the complete archive.
 if not meta(db,'recent_ready',False):
  since=meta(db,'recent_since') or (datetime.datetime.now(UTC).date()-datetime.timedelta(days=31)).isoformat();offset=meta(db,'recent_offset',0)
  with db:putmeta(db,'recent_since',since)
  for _ in range(15):
   payload=query(get,'incidents',since=since,limit=200,offset=offset,sort='newest',lang='en');rows=payload if isinstance(payload,list) else payload['items']
   if not isinstance(rows,list):raise ValueError('Invalid list')
   if offset==0 and not rows:raise ValueError('Empty recent feed')
   with db:
    for r in rows:
     if r.get('state') not in ('withdrawn','merged'):upsert(db,'Incident Details','incident',normalize(r))
    offset+=len(rows);putmeta(db,'recent_offset',offset);putmeta(db,'recent_ready',len(rows)<200);health(db,'Incident Details','backfilling','Recent disclosures imported; archive pending')
   if len(rows)<200:break
   time.sleep(.25)
  if not meta(db,'recent_ready'):return
 cursor=meta(db,'cursor','1970-01-01T00:00:00Z')
 for _ in range(30):
  page=query(get,'changes',since=cursor,limit=500);rows=page['items'];nxt=page['next'];more=page['more']
  if not isinstance(rows,list) or not isinstance(nxt,str) or (more and nxt==cursor):raise ValueError('Invalid changes cursor')
  with db:
   for raw in rows:
    rid=raw.get('id')
    if not rid:raise ValueError('Missing ID')
    if raw.get('state') in ('withdrawn','merged') or raw.get('mergedInto'):db.execute('DELETE FROM records WHERE source=? AND id=?',('Incident Details',rid))
    else:upsert(db,'Incident Details','incident',normalize(raw))
   putmeta(db,'cursor',nxt);putmeta(db,'archive_complete',not more);health(db,'Incident Details','backfilling' if more else 'connected','Historical archive still loading' if more else 'Changes cursor caught up')
  cursor=nxt
  if not more:break
  time.sleep(.25)
def load_incidents(db,get,normalize):
 try:
  _load_changes(db,get,normalize)
 except urllib.error.HTTPError as exc:
  if exc.code not in (500,502,503,504) or not meta(db,'recent_ready'):raise
  # The list API is an independent documented endpoint. Never skip a failed page.
  # Refresh recent disclosures, then page from oldest to newest. Offset paging
  # is not a transactional snapshot; do not claim a complete archive or tombstone sync.
  with db:putmeta(db,'archive_complete',False)
  def page(offset,sort):
   payload=query(get,'incidents',limit=200,offset=offset,sort=sort,lang='en')
   rows=payload if isinstance(payload,list) else payload['items']
   if not isinstance(rows,list):raise ValueError('Invalid incident list')
   return rows
  def save(rows):
   for raw in rows:
    if raw.get('state') in ('withdrawn','merged') or raw.get('mergedInto'):
     db.execute('DELETE FROM records WHERE source=? AND id=?',('Incident Details',str(raw['id'])))
    else:upsert(db,'Incident Details','incident',normalize(raw))
  # Refresh up to 600 newest listings every fallback cycle; preserve archive checkpoint.
  for offset in (0,200,400):
   rows=page(offset,'newest')
   with db:save(rows)
   if len(rows)<200:break
   time.sleep(.35)
  offset=meta(db,'fallback_offset',0)
  finished=meta(db,'fallback_finished',False)
  # Restart an occasional full scan to discover changes to older records.
  last=meta(db,'fallback_finished_at','')
  if finished and last and last[:10] < (datetime.datetime.now(UTC).date()-datetime.timedelta(days=7)).isoformat():
   offset=0;finished=False
  if not finished:
   for _ in range(8):
    rows=page(offset,'oldest');offset+=len(rows);finished=len(rows)<200
    with db:
     save(rows);putmeta(db,'fallback_offset',offset);putmeta(db,'fallback_finished',finished)
     if finished:putmeta(db,'fallback_finished_at',now())
     health(db,'Incident Details','backfilling',f'Changes HTTP {exc.code}; list fallback scanned {offset:,} rows; completeness unverified')
    if finished:break
    time.sleep(.35)
  with db:health(db,'Incident Details','backfilling',f'Changes HTTP {exc.code}; recent list refreshed; historical list scanned {offset:,} rows; '+('list scan finished, completeness unverified' if finished else 'backfill continues'))
def claim(r):
 name=str(r.get('victim') or r.get('post_title') or r.get('name') or '').strip();group=str(r.get('group') or r.get('group_name') or 'Unknown');day=date(r.get('discovered') or r.get('published'));country=str(r.get('country') or '').upper();sector=r.get('activity') or r.get('sector') or r.get('industry') or 'Unknown'
 if not name or not day:raise ValueError('Missing name or discovery date')
 return dict(id='RW-'+digest(name.casefold(),group.casefold(),day),name=name,countries=[country] if re.fullmatch('[A-Z]{2}',country) and country not in ('XX','ZZ') else [],city='',sector=str(sector),type='Ransomware / extortion claim',vector='Unknown',disclosed=day,occurred='',updated='',score=None,severity='Unknown',status='Unknown',confidence='Claimed',people=None,records=None,loss=None,downtime=None,summary='Public ransomware listing; victim-side confirmation, actual compromise date, severity and recovery are not established by this listing.',actor=group,source='Ransomware.live',url=SOURCES['Ransomware.live'],references=[])
def load_claims(db,get):
 # v2 recent endpoint; accumulate rather than replace. No raw leak links or content retained.
 key=os.environ.get('RANSOMWARE_LIVE_API_KEY')
 if key:
  req=urllib.request.Request('https://api-pro.ransomware.live/victims/recent',headers={'X-API-KEY':key,'Accept':'application/json','User-Agent':'CyberAtlas/4.1'})
  with urllib.request.urlopen(req,timeout=30) as response:rows=json.load(response)
 else:
  try:rows=get('https://api.ransomware.live/v2/recentvictims')
  except urllib.error.HTTPError as exc:
   if exc.code==404:raise ValueError('Legacy API HTTP 404; configure RANSOMWARE_LIVE_API_KEY for Pro API') from None
   raise
 rows=rows if isinstance(rows,list) else rows.get('victims',rows.get('data'));out=[]
 if not isinstance(rows,list):raise ValueError('Unrecognised ransomware response')
 for r in rows:
  try:out.append(claim(r))
  except (ValueError,AttributeError):continue
 if not out:raise ValueError('No valid claims')
 with db:
  for r in out:upsert(db,'Ransomware.live','claim',r)
  health(db,'Ransomware.live','connected',f'{len(out)} recent listings retrieved; history accumulates on each poll')
def load_kev(db,get):
 p=get('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json');rows=p['vulnerabilities'];out=[]
 for r in rows:
  out.append(dict(id=r['cveID'],name=r['vulnerabilityName'],disclosed=date(r['dateAdded']),source='CISA KEV',url='https://www.cisa.gov/known-exploited-vulnerabilities-catalog',summary=str(r.get('requiredAction','')),due=r.get('dueDate',''),ransomware=r.get('knownRansomwareCampaignUse',''),scope='Global / not victim geography'))
 if not out:raise ValueError('Empty catalog')
 with db:
  for r in out:upsert(db,'CISA KEV','advisory',r)
  health(db,'CISA KEV','connected',f'{len(out)} catalog entries; not incident counts')
def rss_rows(raw,source,url,scope):
 root=ET.fromstring(raw);rows=[]
 def local(tag):return tag.rsplit('}',1)[-1].lower()
 def field(x,*names):
  for name in names:
   for el in x:
    if local(el.tag)==name and (el.text or '').strip():return el.text.strip()
  return ''
 for x in root.iter():
  if local(x.tag) not in ('item','entry'):continue
  link=field(x,'link','guid','id');title=field(x,'title');d=field(x,'pubdate','published','date','updated')
  for el in x:
   if local(el.tag)=='link' and el.get('href') and el.get('rel','alternate')=='alternate':link=el.get('href');break
  try:day=parsedate_to_datetime(d).date().isoformat()
  except (ValueError,TypeError,OverflowError):day=date(d)
  link=urllib.parse.urljoin(url,link) if link else ''
  if not title or not day or not link.startswith('https://'):continue
  rows.append(dict(id='ADV-'+digest(link),name=title,disclosed=day,source=source,url=link,summary='Open the official advisory for details and recommended actions.',scope=scope))
 if not rows:raise ValueError('Feed returned no entries with a valid title, date and HTTPS link')
 return rows

def load_rss(db,source,url,scope):
 req=urllib.request.Request(url,headers={'User-Agent':'CyberAtlas/4.1 public advisory reader','Accept':'application/rss+xml, application/atom+xml, application/xml, text/xml, */*'})
 with urllib.request.urlopen(req,timeout=35) as response:raw=response.read(8_000_001)
 if len(raw)>8_000_000:raise ValueError('RSS too large')
 rows=rss_rows(raw,source,url,scope)
 with db:
  for r in rows:upsert(db,source,'advisory',r)
  health(db,source,'connected',f'{len(rows)} current feed entries')
def run_source(path,source,fn):
 with closing(open_db(path)) as db:
  try:fn(db)
  except Exception as e:
   with db:health(db,source,'stale' if meta(db,'health:'+source,{}).get('last_success') else 'unavailable',(f'HTTP {e.code} {e.reason}' if isinstance(e,urllib.error.HTTPError) else str(e)[:180] if isinstance(e,ValueError) else type(e).__name__)+' — previous records retained')
def snapshot(path,seed):
 with closing(open_db(path)) as db:
  incidents=read_rows(db,'incident');claims=read_rows(db,'claim');advisories=read_rows(db,'advisory');feeds=[meta(db,'health:'+s,dict(source=s,url=u,status='pending',records=0,last_success=None,detail='Waiting for first fetch')) for s,u in SOURCES.items()]
  # Never sum claims into verified incident count: sources overlap. Keep separate views.
  # Exact stable IDs deduplicate each source. Cross-source potential matches are annotated, not merged.
  idx={}
  def key(r):return re.sub(r'[^a-z0-9]','',str(r['name']).casefold())
  for r in incidents:
   if len(key(r))>=4:idx.setdefault(key(r),[]).append(r)
  for c in claims:
   d=date(c['disclosed']);dt=datetime.date.fromisoformat(d) if d else None
   c['possible_matches']=[i['id'] for i in idx.get(key(c),[]) if dt and date(i.get('disclosed')) and abs((datetime.date.fromisoformat(date(i['disclosed']))-dt).days)<=30 and (not c['countries'] or not i['countries'] or set(c['countries'])&set(i['countries']))][:20]
  success=[x['last_success'] for x in feeds if x.get('last_success') and x['source']=='Incident Details'];st=feeds[0]['status'];status='connected' if st=='connected' else 'backfilling' if st=='backfilling' else 'cached' if incidents else 'snapshot'
  return dict(incidents=incidents or seed,claims=claims,advisories=advisories,feeds=feeds,status=status,fetched=success[0] if success else None,snapshot='2026-12-15',archive_complete=meta(db,'archive_complete',False),is_preview=not incidents,db_records=len(incidents),claim_count=len(claims),advisory_count=len(advisories))
