import argparse
import http.server
import json
import os
import socketserver
import sys
import threading

CORPUS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "corpus")


class LabCorpusHTTPHandler(http.server.SimpleHTTPRequestHandler):
    """
    Handler HTTP especializado para o laboratório de testes do WKrawler.
    Serve o corpus sintético estático e provê endpoint JSON dinâmico para simulação de SPAs.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=CORPUS_DIR, **kwargs)

    def do_GET(self):
        # Endpoint de API dinâmica consumido pela página dynamic_spa.html
        if self.path == "/api/dynamic-data":
            data = {
                "email": "spa.analyst@cyberonelab.org",
                "email_secondary": "suporte.tecnico@cyberonelab.org",
                "doge_wallet": "D6g1Gq8p9A7s5D3f2G1h9J9k8L7z6X5c4V",
                "xrp_wallet": "rEb8TK3gBgk5auZyybMfgdH2rN2HSZyUys",
                "username": "@spa_dynamic_bot",
                "next_link": "/static_subpage.html",
            }
            content = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(content)
            return

        # Redirecionamento da raiz para /index.html
        if self.path in ("", "/"):
            self.path = "/index.html"

        return super().do_GET()

    def end_headers(self):
        # Permite CORS para inspeção pericial
        self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def log_message(self, format, *args):
        # Permite suprimir logs barulhentos quando executado via pytest
        if os.getenv("WKRAWLER_LAB_QUIET", "0") == "1":
            return
        sys.stderr.write(f"[LabServer] {self.address_string()} - {format % args}\n")


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class LabServerManager:
    def __init__(self, host: str = "127.0.0.1", port: int = 8080):
        self.host = host
        self.port = port
        self.server: ThreadedTCPServer | None = None
        self.thread: threading.Thread | None = None

    def start(self, wait_ready: bool = True) -> int:
        self.server = ThreadedTCPServer((self.host, self.port), LabCorpusHTTPHandler)
        self.port = self.server.server_address[1]  # Permite porta 0 (efêmera)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        print(f"[+] Servidor HTTP do Laboratório em execução em: http://{self.host}:{self.port}")
        return self.port

    def stop(self):
        if self.server:
            print("[*] Encerrando servidor HTTP do Laboratório...")
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2.0)
            self.thread = None
        print("[+] Servidor HTTP do Laboratório encerrado.")


def main():
    parser = argparse.ArgumentParser(
        description="Servidor HTTP do Corpus Sintético Controlado (WKrawler Lab)"
    )
    parser.add_argument("--host", default="127.0.0.1", help="Endereço de escuta (padrão: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Porta de escuta (padrão: 8080)")
    args = parser.parse_args()

    manager = LabServerManager(host=args.host, port=args.port)
    manager.start()
    print("[*] Pressione Ctrl+C para encerrar o servidor.")
    try:
        while True:
            import time

            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[!] Interrupção solicitada.")
    finally:
        manager.stop()


if __name__ == "__main__":
    main()
