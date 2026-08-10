from http.server import BaseHTTPRequestHandler, HTTPServer
import datetime


class CallbackHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        print(
            f'[OOB CALLBACK] {datetime.datetime.now()} '
            f'token={self.path} from={self.client_address[0]}',
            flush=True,
        )
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'OK')

    def log_message(self, *args):
        pass


if __name__ == '__main__':
    print('[*] OOB Callback listener on 0.0.0.0:8888', flush=True)
    HTTPServer(('0.0.0.0', 8888), CallbackHandler).serve_forever()
