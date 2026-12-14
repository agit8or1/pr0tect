"""Correlate sequential loopback requests on one Linux monotonic clock."""
from bisect import bisect_right
from collections import defaultdict
from math import ceil, isfinite


def overlap(a,b,c,d):
    return max(0,min(b,d)-max(a,c))


def require(valid):
    if not valid:
        raise ValueError('Incomplete or inconsistent request timing evidence')


def ordered(values):
    return all(isfinite(t) for t in values) and all(a<=b for a,b in zip(values,values[1:]))


def correlate(clients, server, expected):
    """Join on local socket and in-order exchange. Export only aggregate timings."""
    traces,stalls = server
    require(clients and clients.keys()==traces.keys() and expected>0)
    require(ordered([t for interval in stalls for t in interval]))
    ends = [b for a,b in stalls]
    by_kind = defaultdict(list)
    for port,lane in clients.items():
        require(lane and len(lane)==len(traces[port]))
        prior = None
        for (kind,scheduled,dispatch,finish),row in zip(lane,traces[port],strict=True):
            require(kind in ('read','json','upload'))
            inspect,inspected = row['inspection'],row['inspected']
            sent,received = row['upstream'],row['returned']
            audit,commit = row['audit'],row['committed']
            require(ordered([scheduled,dispatch,inspect,inspected,sent,received,finish]))
            require(ordered([received,audit,commit]))
            blocked = 0
            if prior:
                require(prior['committed']<=inspect)
                blocked = overlap(dispatch,inspect,prior['audit'],prior['committed'])
            stall = 0
            for i in range(bisect_right(ends,dispatch),len(stalls)):
                a,b = stalls[i]
                if a>=finish:
                    break
                stall += overlap(dispatch,finish,a,b)
            by_kind[kind].append(dict(total=finish-scheduled,dispatch_lag=dispatch-scheduled,
                before_inspection=inspect-dispatch,inspection=inspected-inspect,
                upstream=received-sent,other=(sent-inspected)+(finish-received),
                prior_audit_overlap=blocked,loop_overlap=stall))
            prior = row
    require(sum(map(len,by_kind.values()))==expected)
    result = {}
    for kind,samples in by_kind.items():
        count = ceil(len(samples)/100)
        slow = sorted(samples,key=lambda s:s['total'],reverse=True)[:count]
        result[kind] = dict(requests=len(samples),slowest=count,
            mean_ms={key:round(1000*sum(s[key] for s in slow)/count,3) for key in slow[0]})
    return result
