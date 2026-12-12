"""show.py EVENTS [kinds] [skipimps] : compact view of an events.jsonl"""
import json,sys
SKIP={'_malloc','_free','_pthread_mutex_lock','_pthread_mutex_unlock','_pthread_self','_pthread_mach_thread_np','_vm_region_recurse_64','internal_6723d4','_memcpy','_memset','_bzero','_calloc','_realloc','_pthread_once','_strlen','_objc_retain','_objc_release','__Znwm','__ZdlPv','_objc_autorelease','_objc_retainAutoreleasedReturnValue','_pthread_cond_broadcast','_pthread_cond_signal','internal_3634d0','internal_86f4ec','internal_fdbc4','internal_6559ac','internal_1d5ac0','internal_552464'}
kinds=set(sys.argv[2].split(',')) if len(sys.argv)>2 and sys.argv[2] else None
for l in open(sys.argv[1]):
    r=json.loads(l)
    if kinds and r['k'] not in kinds: continue
    if r['k']=='imp' and r['name'] in SKIP: continue
    k=r.pop('k'); i=r.pop('i'); r.pop('t'); th=r.pop('th')
    if k=='imp':
        print(i,th,'IMP',r['name'],r.get('s',''),r.get('s2',''),r['lr'])
    elif k=='sys':
        print(i,th,'SYS',r['name'],r.get('path',''),r.get('ret',r.get('err','')),r['caller'],r['a'][:3] if 'path' not in r else '')
    elif k=='node':
        print(i,th,'NODE',r['name'],r.get('lr',''),{x:r[x] for x in r if x in ('msg','id','set','clear','x0','x1')})
    else:
        print(i,th,k.upper(),json.dumps(r)[:250])
