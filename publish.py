"""Build a read-only, noncommercial Pages snapshot. No credentials in site files."""
import json, os, shutil, sys
from pathlib import Path
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parent
CACHE=ROOT/'.public-cache'; CACHE.mkdir(exist_ok=True)
# Dedicated database, never the user's local database.
os.environ['CYBER_ATLAS_DB']=str(CACHE/'public.sqlite3')
import engine, server, telemetry, atlas5
DB=server.DB
PUBLIC_SOURCES={'Incident Details','CISA KEV'}

def collect():
    # Only the licensed incident source and public US government catalog.
    with ThreadPoolExecutor(4) as pool:
        jobs=[pool.submit(engine.run_source,DB,'Incident Details',lambda d:engine.load_incidents(d,server.get,server.normalize)),pool.submit(engine.run_source,DB,'CISA KEV',lambda d:engine.load_kev(d,server.get))]
        token=os.environ.get('CLOUDFLARE_API_TOKEN')
        if token:
            for key in ('layer3','layer7'):
                jobs.append(pool.submit(telemetry.run_source,DB,key,lambda key=key:telemetry.cloudflare(server.get,key,token)))
        for job in jobs:job.result()
    if not token:
        with closing(engine.open_db(DB)) as db,db:
            for key in ('layer3','layer7'):
                old=engine.meta(db,'telemetry:'+key,{})
                engine.putmeta(db,'telemetry:'+key,dict(old,status='not configured',checked=engine.now()))

def build(out):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    snap=engine.snapshot(DB,[])
    snap['incidents']=[r for r in snap['incidents'] if r.get('source')=='Incident Details']
    snap['claims']=[];snap['claim_count']=0
    snap['advisories']=[r for r in snap['advisories'] if r.get('source')=='CISA KEV']
    snap['advisory_count']=len(snap['advisories']);snap['db_records']=len(snap['incidents'])
    snap['is_preview']=False
    snap['feeds']=[f for f in snap['feeds'] if f.get('source') in PUBLIC_SOURCES]
    for source in ('Ransomware.live','NZ NCSC','ACSC Australia','UK NCSC','CERT-EU'):
        snap['feeds'].append(dict(source=source,url=engine.SOURCES[source],status='local only',records=0,last_success=None,detail='Not republished in public edition; see official source.'))
    t=telemetry.snapshot(DB)
    t['dshield']={'source':'SANS ISC / DShield','status':'local only','fetched':None}
    snap['radar']=t['layer3'];snap['published_at']=engine.now();snap['public_snapshot']=True
    for name in ('index.html',):
        text=(ROOT/'static'/name).read_text(encoding='utf-8')
        text=text.replace("fetch('/api/dashboard'", "fetch('./data/dashboard.json'").replace("fetch('/api/telemetry'", "fetch('./data/telemetry.json'")
        text=text.replace('Global cyber intelligence observatory / 05','Global cyber intelligence observatory / PUBLIC')
        text=text.replace('<main><nav', '<main><div style="padding:12px;border:1px solid #24364b;margin-bottom:12px;color:#8fa7be"><strong>PUBLIC SNAPSHOT · non-commercial research</strong> — scheduled hourly, not a real-time event stream. <span id="publishedAt">Awaiting snapshot</span><br>Data: <a href="https://www.incidentdetails.com/en/data">Incident Details</a> (CC BY 4.0, normalised), <a href="https://radar.cloudflare.com/about">Cloudflare Radar</a> (CC BY-NC 4.0, mapped aggregates), <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">CISA KEV</a>; map: Natural Earth. <a href="https://www.ncsc.govt.nz/alerts/">NZ NCSC alerts</a> · <a href="https://www.cyber.gov.au/">ACSC alerts</a>. Other feeds and AI available locally.</div><nav')
        text=text.replace('state=s;data=s[', "state=s;let age=Date.now()-Date.parse(s.published_at);$('publishedAt').textContent='Published '+new Date(s.published_at).toLocaleString()+(age>2*3600000?' · STALE SNAPSHOT':'');if(age>2*3600000||!s.fetched||Date.now()-Date.parse(s.fetched)>2*3600000)s.status='cached';data=s[")
        text=text.replace("$('feedstatus').classList.toggle('good',s.status==='connected');", "$('feedstatus').classList.toggle('good',s.status==='connected');$('feedstatus').textContent='◉ PUBLISHED SNAPSHOT · '+(s.status==='cached'?'INCIDENT DATA STALE':s.status==='backfilling'?'ARCHIVE BACKFILLING':'SEE SOURCE HEALTH');")
        text=text.replace('15*60*1000','2*60*60*1000')
        text=text.replace('Configure the Cloudflare API token in the local terminal.','The publisher has not configured a Radar token.').replace('Launch the Python server for live data, or check the connection and source health.','Check snapshot age and source health.').replace('Start the local server and wait for a successful telemetry snapshot.','No successful published telemetry snapshot yet.')
        text=text.replace("$('aiSummary').onclick=()=>requestSummary(r.id);", "$('aiSummary').disabled=true;$('aiOutput').textContent='AI summaries are only available in the local edition.';")
        text=text.replace('Seven dated preview records only. Launch the Python server to fetch and accumulate live data. No simulated incidents.','No published incident snapshot available. Check the publishing workflow.')
        text=text.replace('world=window.WORLD?.features||[];data=window.SEED||[];', 'world=window.WORLD?.features||[];window.SEED=[];data=[];')
        # The sample data is not counted or used on the public site; remove embedded seed entirely if possible.
        (out/name).write_text(text,encoding='utf-8')
    for asset in ('atlas5.js','atlas5.css'):
        shutil.copyfile(ROOT/'static'/asset,out/asset)
    (out/'.nojekyll').touch();(out/'data').mkdir(exist_ok=True)
    for name,obj in [('dashboard',snap),('telemetry',t),('history',atlas5.history(DB))]:
        (out/'data'/f'{name}.json').write_text(json.dumps(obj,ensure_ascii=False,separators=(',',':')),encoding='utf-8')
    print(f"Published snapshot: {snap['db_records']} incident records, {snap['advisory_count']} advisories. Archive complete: {snap['archive_complete']}")

if __name__=='__main__':
    if '--no-fetch' not in sys.argv:collect()
    build(ROOT/'site')
    with closing(engine.open_db(DB)) as db:db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
