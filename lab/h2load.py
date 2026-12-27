"""Use a single pair of processes to check parallel H2 isolation and backpressure."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
from pathlib import Path
import random
import socket
import tempfile
import threading
import time

from pki import issue
from recovery import Carrier
from run import Lab, Network, LOCAL, Process, clock, exchange, finish, millis, port_at, receive, require, wait

PARALLEL=8
SIZE=8*1024*1024
ROUNDS=3

def exercise(pair, address, gate, payload, reading, progress):
    with socket.create_connection(address, timeout=5) as app:
        app.settimeout(20)
        exchange(app,payload[:64])
        gate.wait(timeout=15)
        start=clock()
        # Delay this reader to put pressure on HTTP/2 flow control while the
        # other clients continue their own ordered transfers.
        if pair==0:
            app.sendall(payload[:1024*1024])
            reading.set()
            require(progress.wait(timeout=4),'no sibling progress while reader was paused')
            time.sleep(.3)
            receive(app,payload[:1024*1024])
            exchange(app,payload[1024*1024:])
        else:
            require(reading.wait(timeout=5),'reader did not pause')
            exchange(app,payload[:131072])
            progress.set()
            exchange(app,payload[131072:])
        finish(app)
        return dict(index=pair,echo_ms=millis(start),sha256=hashlib.sha256(payload).hexdigest(),
                    verified_bytes=len(payload),fin=True)

def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--bin',type=Path,required=True)
    cli.add_argument('--out',type=Path,required=True)
    args=cli.parse_args()
    args.bin=args.bin.resolve(strict=True)
    args.out.mkdir(parents=True,exist_ok=False)
    report=dict(ok=False,binary_sha256=hashlib.sha256(args.bin.read_bytes()).hexdigest(),
                network='loopback',parallel=PARALLEL,warmup_each=64,rounds=[])
    with tempfile.TemporaryDirectory(dir=args.out.resolve()) as tmp, contextlib.ExitStack() as cleanup:
        root=Path(tmp)
        issue(root)
        net=Network(False)
        cleanup.callback(net.close)
        lab=Lab(args,root,net,cleanup,https=True)
        # The relay closes its listener after accepting exactly one TCP socket.
        hop=cleanup.enter_context(contextlib.closing(Carrier(lab.server)))
        address=LOCAL,port_at(LOCAL)
        client=Process('load',[args.bin,'client','--listen',f'{LOCAL}:{address[1]}','--server',hop.endpoint,
                       '--identity',root/'client','--transport','h2','--https-name','relay.lab.test'],root)
        cleanup.callback(client.close)
        wait(lambda:'client ready' in client.events(),'no client listener')
        # Keep one reference alive across the gaps between the three batches.
        anchor=cleanup.enter_context(socket.create_connection(address,timeout=5))
        exchange(anchor,b'anchor')
        with concurrent.futures.ThreadPoolExecutor(max_workers=PARALLEL) as pool:
            for n in range(ROUNDS):
                gate=threading.Barrier(PARALLEL)
                reading,progress=threading.Event(),threading.Event()
                tasks=[pool.submit(exercise,i,address,gate,random.Random(100*n+i).randbytes(SIZE),reading,progress)
                       for i in range(PARALLEL)]
                samples=[task.result() for task in tasks]
                report['rounds'].append(samples)
                print(n+1,'ok',len(samples),flush=True)
        n=PARALLEL*ROUNDS
        exchange(anchor,b'still here')
        finish(anchor)
        require(lab.echo.connections==n+1 and lab.echo.total==n*(SIZE+64)+16,'connection or byte count')
        for events,keyword in [(client.events(),'connected path='),(lab.service.events(),'accepted path=')]:
            require(events.count(keyword)==events.count(keyword+'h2 epoch=0')==n+1,'unexpected transport')
        count=client.events().count('h2 carrier established')
        require(count==1 and hop.accepted.is_set(),'unexpected carrier count')
        report.update(ok=True, target_connections=lab.echo.connections,bytes_at_target=lab.echo.total,
                      verified_bytes=n*SIZE,h2_tls_connections=count,anchor_bytes=16,
                      sibling_progress_before_reader_resumed=True)
    (args.out/'h2load.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    main()
