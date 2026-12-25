# Sends each case to a real server and prints what comes back, and whether the connection is still open after that.
import socket,sys,re
host,port,cases="127.0.0.1",int(sys.argv[1]),sys.argv[2]
for l in open(cases):
    name,req=l.rstrip("\n").split("\t",1)
    req=re.sub(r"\{a\*(\d+)\}",lambda m:"a"*int(m[1]),req)
    b=re.sub(rb"\\(r|n|x(..))",lambda m: b"\r" if m[1]==b"r" else b"\n" if m[1]==b"n" else bytes([int(m[2],16)]),req.encode("latin1"))
    s=socket.create_connection((host,port)); s.settimeout(0.3)
    got=b"";end="open"
    try:
        s.sendall(b)
        while True:
            d=s.recv(65536)
            if not d: end="closed";break
            got+=d
    except socket.timeout: pass
    except OSError as e: end="reset"
    t=got.decode("latin1"); t=re.sub(r"([Dd]ate): [^\r]*",r"\1: now",t)
    print(name,end,t.replace("\\","\\\\").replace("\r","\\r").replace("\n","\\n"),sep="\t")
