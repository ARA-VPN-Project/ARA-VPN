import json
from pathlib import Path
import subprocess as sp
for side, other, addr, physical, field in (("edge","192.0.2.20","192.0.2.10","left","dport"),("exit","192.0.2.10","192.0.2.20","right","sport")):
    status=json.loads(Path("/run/ara-backbone/lab-"+side+"/status.json").read_text())
    route=status["route"]
    for protocol in ("tcp","udp"):
        for port in status[protocol]:
            p=sp.run(["ip","-n",side,"-j","route","get",other,"from",addr,"ipproto",protocol,field,str(port)],capture_output=True, text=True)
            if route=="unavailable":
                assert p.returncode!=0 and any(msg in p.stderr.lower() for msg in ("unreachable","no route to host")),(p.stdout,p.stderr)
            else:
                dev=json.loads(p.stdout)[0]["dev"]
                assert dev==dict(ipip="araw-lab-i",gre="araw-lab-g",direct=physical)[route],(side,protocol,port,route,dev)
    print("Verified",side,route,"TCP",status["tcp"],"UDP",status["udp"])
