import json, sys, threading, time
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pyftpdlib.authorizers import DummyAuthorizer, AuthenticationFailed
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

LOG = open('/tmp/hp_events.jsonl', 'a')
LOCK = threading.Lock()


def log(svc, ip, detail):
    with LOCK:
        LOG.write(json.dumps(dict(t=round(time.time(), 3), svc=svc, ip=ip, detail=detail)) + '\n')
        LOG.flush()


class HttpTrap(SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):                    # dipanggil untuk setiap permintaan
        ua = self.headers.get('User-Agent', '') if getattr(self, 'headers', None) else ''
        log('http', self.client_address[0],
            f"{getattr(self, 'command', '?')} {getattr(self, 'path', '?')} {ua}")


class FtpTrap(DummyAuthorizer):
    def validate_authentication(self, username, password, handler):
        log('ftp', handler.remote_ip, f'{username}:{password}')   # kredensial yang dicoba penyerang
        raise AuthenticationFailed('Authentication failed.')      # pesan sama dengan server asli


if __name__ == '__main__':
    http_port, ftp_port = (int(p) for p in sys.argv[1:3]) if len(sys.argv) > 2 else (80, 21)
    http = ThreadingHTTPServer(('0.0.0.0', http_port), partial(HttpTrap, directory='/tmp/hp_www'))
    threading.Thread(target=http.serve_forever, daemon=True).start()
    FTPHandler.authorizer = FtpTrap()
    FTPServer(('0.0.0.0', ftp_port), FTPHandler).serve_forever()
