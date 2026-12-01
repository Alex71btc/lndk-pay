"""Generate disposable test-only certificates; never access a real node or CA."""
from functools import lru_cache
from pathlib import Path
import subprocess
import tempfile
import ssl


@lru_cache(maxsize=1)
def certificates():
    with tempfile.TemporaryDirectory() as directory:
        root=Path(directory)
        def run(*args):
            subprocess.run(['openssl',*args],cwd=root,check=True,capture_output=True,timeout=10)
        run('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
            '-keyout','ca.key','-out','ca.crt','-days','1','-subj','/CN=Wallet Test CA',
            '-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
        run('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes',
            '-keyout','leaf.key','-out','leaf.csr','-subj','/CN=node.local')
        (root/'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:node.local,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
        run('x509','-req','-in','leaf.csr','-CA','ca.crt','-CAkey','ca.key','-CAcreateserial',
            '-out','leaf.crt','-days','1','-extfile','leaf.ext')
        return {name:(root/name).read_text() for name in ('ca.crt','leaf.crt','leaf.key')}


def handshake(client_context, server_context, hostname='node.local'):
    client_in,client_out,server_in,server_out=(ssl.MemoryBIO() for _ in range(4))
    client=client_context.wrap_bio(client_in,client_out,server_hostname=hostname)
    server=server_context.wrap_bio(server_in,server_out,server_side=True)
    complete=[False,False]
    for _ in range(50):
        for index,connection in enumerate((client,server)):
            try:
                connection.do_handshake();complete[index]=True
            except ssl.SSLWantReadError:
                pass
        if client_out.pending:server_in.write(client_out.read())
        if server_out.pending:client_in.write(server_out.read())
        if all(complete):return
    raise AssertionError('TLS handshake did not complete')
