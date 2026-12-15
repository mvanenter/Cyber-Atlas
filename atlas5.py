"""Version 5 additive, read-only analytics helpers and local archive import."""
import datetime as dt, json, os, re, urllib.request, argparse
from contextlib import closing
from pathlib import Path
import engine
UTC=dt.timezone.utc

def record_sample(db, layer, data):
    if layer not in ('layer3','layer7') or data.get('status')!='connected' or not data.get('fetched'): return
    db.execute('CREATE TABLE IF NOT EXISTS telemetry_history(layer TEXT, hour TEXT, body TEXT, PRIMARY KEY(layer,hour))')
    hour=dt.datetime.fromisoformat(data['fetched'].replace('Z','+00:00')).astimezone(UTC).replace(minute=0,second=0,microsecond=0).isoformat()
    clean={k:data.get(k) for k in ('pairs','window','provider_updated','fetched','unit')}
    db.execute('INSERT OR REPLACE INTO telemetry_history VALUES (?,?,?)',(layer,hour,json.dumps(clean)))
    cutoff=(dt.datetime.now(UTC)-dt.timedelta(days=370)).isoformat()
    db.execute('DELETE FROM telemetry_history WHERE hour < ?',(cutoff,))

def history(dbpath):
    with closing(engine.open_db(dbpath)) as db:
        db.execute('CREATE TABLE IF NOT EXISTS telemetry_history(layer TEXT, hour TEXT, body TEXT, PRIMARY KEY(layer,hour))')
        return {layer:[dict(json.loads(body),hour=hour) for hour,body in db.execute('SELECT hour,body FROM telemetry_history WHERE layer=? ORDER BY hour',(layer,))] for layer in ('layer3','layer7')}

def month_list(start,end):
    if not re.fullmatch(r'\d{4}-\d{2}',start) or not re.fullmatch(r'\d{4}-\d{2}',end): raise ValueError('Use YYYY-MM')
    a=dt.date.fromisoformat(start+'-01'); b=dt.date.fromisoformat(end+'-01')
    if a>b or b>dt.datetime.now(UTC).date().replace(day=1):raise ValueError('Invalid month range')
    while a<=b:
        yield a.strftime('%Y-%m'); a=dt.date(a.year+(a.month==12),a.month%12+1,1)

def import_claim_month(db, month, fetch):
    y,m=month.split('-'); rows=fetch(f'https://api-pro.ransomware.live/victims?year={y}&month={m}')
    rows=rows if isinstance(rows,list) else rows.get('victims',rows.get('data'))
    if not isinstance(rows,list):raise ValueError('Unrecognised monthly API response')
    out=[]; rejected=0
    for r in rows:
        try:
            item=engine.claim(r)
            if item['disclosed'][:7]!=month: rejected+=1;continue
            out.append(item)
        except (ValueError,AttributeError,TypeError):rejected+=1
    with db:
        for r in out:engine.upsert(db,'Ransomware.live','claim',r)
        engine.putmeta(db,'rw_month:'+month,{'returned':len(rows),'accepted':len(out),'rejected':rejected,'checked':engine.now(),'complete':False})
    return len(rows),len(out),rejected

def recovery_notes(path):
    """Local analyst evidence, never auto-promoted to official incident status."""
    if not Path(path).is_file():return []
    data=json.loads(Path(path).read_text(encoding='utf-8'));out=[]
    if not isinstance(data,list):raise ValueError('Recovery evidence must be a JSON array')
    for r in data:
        if not isinstance(r,dict):continue
        url=str(r.get('url','')); day=engine.date(r.get('date')); status=str(r.get('status','')).lower(); note=str(r.get('note','')).strip();rid=str(r.get('id','')).strip()
        if rid and day and url.startswith('https://') and '.onion' not in url and status in ('contained','resolved','recovering','ongoing','unknown') and note:
            out.append(dict(id=rid,date=day,status=status,note=note[:1000],url=url))
    return sorted(out,key=lambda r:r['date'],reverse=True)

def local_archive(args):
    import time
    key=os.environ.get('RANSOMWARE_LIVE_API_KEY')
    if not key:raise SystemExit('Set RANSOMWARE_LIVE_API_KEY in this terminal first.')
    root=Path(__file__).resolve().parent; path=Path(os.environ.get('CYBER_ATLAS_DB',root/'atlas.sqlite3'))
    if '.public-cache' in path.parts:raise SystemExit('Ransomware archive is local only.')
    def fetch(url):
        req=urllib.request.Request(url,headers={'X-API-KEY':key,'Accept':'application/json','User-Agent':'CyberAtlas/4.1'})
        with urllib.request.urlopen(req,timeout=30) as r:return json.load(r)
    with closing(engine.open_db(path)) as db:
        for month in month_list(args.start,args.end):
            if engine.meta(db,'rw_month:'+month) and not args.retry:
                print(month,'already attempted; use --retry to refresh');continue
            try:
                n,a,b=import_claim_month(db,month,fetch);print(month,f'{n} returned, {a} accepted, {b} rejected; completeness unverified',flush=True)
            except Exception as exc:
                print(month,'stopped:',type(exc).__name__,getattr(exc,'code',''));raise SystemExit(1)
            time.sleep(2)
    print('Local archive import finished. No claims published.')

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--start',required=True);p.add_argument('--end',required=True);p.add_argument('--retry',action='store_true');local_archive(p.parse_args())
