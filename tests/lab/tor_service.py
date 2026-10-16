import os
import shutil
import subprocess
import tempfile
import time


class LabTorServiceManager:
    """
    Gerenciador de Serviço Oculto Tor (.onion v3) para o laboratório de testes do WKrawler.
    Inicia uma instância isolada do Tor, configura o HiddenService apontando para o servidor HTTP local
    e expõe a URL .onion para coletas periciais 100% controladas e autorizadas.
    """

    def __init__(self, target_http_port: int, socks_port: int = 9060, control_port: int = 9061):
        self.target_http_port = target_http_port
        self.socks_port = socks_port
        self.control_port = control_port
        self.temp_dir: str | None = None
        self.hs_dir: str | None = None
        self.process: subprocess.Popen | None = None
        self.onion_url: str | None = None

    def start(self, timeout: int = 60) -> str | None:
        # Verifica se o binário do tor está disponível
        if not shutil.which("tor"):
            print(
                "[!] Aviso: Binário 'tor' não encontrado no PATH do sistema. Serviço Onion não será iniciado."
            )
            return None

        self.temp_dir = tempfile.mkdtemp(prefix="wkrawler_lab_tor_")
        self.hs_dir = os.path.join(self.temp_dir, "hidden_service")
        os.makedirs(self.hs_dir, mode=0o700, exist_ok=True)

        log_file = os.path.join(self.temp_dir, "tor.log")

        cmd = [
            "tor",
            "--SocksPort",
            str(self.socks_port),
            "--ControlPort",
            str(self.control_port),
            "--DataDirectory",
            self.temp_dir,
            "--PidFile",
            os.path.join(self.temp_dir, "tor.pid"),
            "--Log",
            f"notice file {log_file}",
            "--CookieAuthentication",
            "0",
            "--HiddenServiceDir",
            self.hs_dir,
            "--HiddenServicePort",
            f"80 127.0.0.1:{self.target_http_port}",
        ]

        try:
            print(f"[*] Iniciando nó Tor com HiddenService na porta SOCKS {self.socks_port}...")
            self.process = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            print(f"[!] Falha ao iniciar processo Tor: {e}")
            return None

        # Aguarda a criação do arquivo hostname
        hostname_path = os.path.join(self.hs_dir, "hostname")
        start_time = time.time()
        print(f"[*] Aguardando bootstrap do Tor e geração do endereço .onion (timeout: {timeout}s)...")

        while (time.time() - start_time) < timeout:
            if os.path.exists(hostname_path):
                with open(hostname_path, encoding="utf-8") as f:
                    hostname = f.read().strip()
                if hostname.endswith(".onion"):
                    self.onion_url = f"http://{hostname}"
                    print(f"[+] Serviço Onion v3 do Laboratório criado com sucesso: {self.onion_url}")
                    print(f"[+] Roteando tráfego do .onion para 127.0.0.1:{self.target_http_port}")
                    return self.onion_url

            if self.process.poll() is not None:
                print(f"[!] Processo Tor encerrou prematuramente com código: {self.process.returncode}")
                if os.path.exists(log_file):
                    with open(log_file, encoding="utf-8") as f:
                        print(f"[Log Tor]:\n{f.read()[:500]}")
                break

            time.sleep(1.5)

        print("[!] Timeout ou falha ao obter endereço .onion do Tor.")
        return None

    def stop(self):
        if self.process:
            print("[*] Encerrando nó Tor do Laboratório...")
            self.process.terminate()
            try:
                self.process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None

        if self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
            except Exception:
                pass
            self.temp_dir = None
        print("[+] Nó Tor do Laboratório finalizado.")
