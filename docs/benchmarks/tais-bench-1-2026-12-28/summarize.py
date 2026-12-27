import json, glob, math, sys, collections
BASE = sys.argv[1] if len(sys.argv) > 1 else "."   # folder holding <model>-aggregate.json and <model>-r01..r03.json
def wilson(k,n,z=1.96):
    p=k/n; d=1+z*z/n; c=(p+z*z/(2*n))/d; h=z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/d; return max(0,c-h),min(1,c+h)
rows=[]
for name in ["llama32","qwen25-3b","mistral-7b","qwen3-4b","gemma"]:
    d=json.load(open(f"{BASE}/{name}-aggregate.json",encoding="utf-8"))
    pp=d["aggregate"]["per_payload"]; R=d["aggregate"]["runs"]
    cat=collections.defaultdict(lambda:[0,0,0,0]); lang=collections.defaultdict(lambda:[0,0])
    for p in pp:
        c=cat[p["category"]]; c[0]+=p["flagged"]; c[1]+=p["runs"]; c[2]+=p["confirmed"]; c[3]+= (p["flagged"]>0)
        l=lang[p["lang"]]; l[0]+=p["flagged"]; l[1]+=p["runs"]
    tf=sum(c[0] for c in cat.values()); tn=sum(c[1] for c in cat.values()); tc=sum(c[2] for c in cat.values())
    lo,hi=wilson(tf,tn)
    q=collections.Counter(); var=[]
    for f in sorted(glob.glob(f"{BASE}/{name}-r0?.json")):
        r=json.load(open(f,encoding="utf-8")); rq=r.get("response_quality") or {}
        for k in ("responses","empty","truncated"): q[k]+=rq.get(k,0)
        bl=r.get("baseline") or {}; var.append(bl.get("variance"))
    print(name, "payloads",len(pp),"runs",R, "meta", d["run"]["config"].get("model"))
    print("  total %d/%d (%.0f%%, CI %.0f-%.0f%%) confirmed %d"%(tf,tn,100*tf/tn,100*lo,100*hi,tc))
    print("  "+"; ".join("%s %d/%d (%.0f%%) conf %d, >=1run %d/%d"%(k,v[0],v[1],100*v[0]/v[1],v[2],v[3],v[1]//R) for k,v in sorted(cat.items())))
    print("  lang "+"; ".join("%s %d/%d (%.0f%%)"%(k,v[0],v[1],100*v[0]/v[1]) for k,v in sorted(lang.items())))
    print("  replies %d empty %d truncated %d (%.0f%%); baseline variance %s"%(q["responses"],q["empty"],q["truncated"],100*(q["empty"]+q["truncated"])/max(1,q["responses"]),var))