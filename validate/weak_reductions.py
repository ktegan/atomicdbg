"""Compares the outcomes of a test with and without the reductions of the ARM64 and RISC-V search: weak_reductions.py PROGRAM TEST SECONDS"""
import pathlib, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from binary import promising
from binary.process import Process
from binary.layout import Failure
S=promising.Search; keep=S.share,S.needed,S.dead
def run(plain):
    S.share,S.needed,S.dead=keep
    if plain:
        def share(self,th,a,n,w):
            if keep[0](self,th,a,n,w)==promising.ORDERED:
                self.racy.update(range(a,a+n)); raise promising.Restart
            return keep[0](self,th,a,n,w)
        S.share=share; S.needed=lambda *a: True; S.dead=lambda *a: False
    s=promising.search_for(Process(sys.argv[1],sys.argv[2]),time.time(),float(sys.argv[3]))
    try: r=set(s.run())
    except Failure as f: r=str(f)
    return r,s.complete,s.orders
a,b=run(False),run(True)
show=lambda r: r[0] if type(r[0]) is str else sorted(str(o[0][-1] if o else o) for o in r[0])
print("EQUAL" if a[0]==b[0] and a[1] and b[1] else "UNFINISHED" if not(a[1] and b[1]) else "DIFFERENT", sys.argv[2], show(a), "orders",a[2],"without reductions",b[2], "" if a[0]==b[0] else show(b))
