import json,sys,os
# Usage: python3 summarise.py results <machine> [<machine> ...]   (ns per call; MiB/s for the 1 MiB rows; '!' marks runs more than 10% apart)
S=sys.argv[1]; machines=sys.argv[2:]
def load(m,kind):
    rs=[json.load(open(f'{S}/{m}-{kind}-run{i}.json')) for i in (1,2)]
    out={}; worst=0
    for a,b in zip(rs[0]['rows'],rs[1]['rows']):
        k=(a['fn'],a['impl'] if kind=='libs' or 'crate' not in a['impl'] else a['impl']+' (soft)',a['bytes'])
        out[k]=((a['ns_median']+b['ns_median'])/2, abs(a['ns_median']/b['ns_median']-1))
    return out,rs[0]['features']
data={}
for m in machines:
    d,feat=load(m,'libs'); s,_=load(m,'libs-soft')
    for k,v in s.items():
        if '(soft)' in k[1]: d[k]=v
    data[m]=d; print(m,feat)
keys=sorted({k for d in data.values() for k in d}, key=lambda k:(['Keccak-256','SHA-256','SHAKE256-384','TurboSHAKE256-384','SHA3-384','SHA-384'].index(k[0]),k[2],k[1]))
print(f"{'function':18} {'impl':28} {'bytes':>8} "+' '.join(f'{m:>14}' for m in machines))
for k in keys:
    cells=[]
    for m in machines:
        v=data[m].get(k)
        if not v: cells.append(f"{'':>14}"); continue
        val = v[0] if k[2]<1000 else (k[2]/1048576)/(v[0]*1e-9)
        flag='!' if v[1]>0.10 else ' '
        cells.append(f"{val:>13.1f}{flag}")
    print(f"{k[0]:18} {k[1]:28} {k[2]:>8} "+' '.join(cells))
