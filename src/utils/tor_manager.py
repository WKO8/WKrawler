import os
import shutil
import socket
import subprocess
import tempfile
import time
from typing import List


class TorManager:
    def __init__(self, base_port: int = 9050, instance_count: int = 5):
        self.base_port = base_port
        self.instance_count = instance_count
        self.processes: List[subprocess.Popen] = []
        self.temp_dir = tempfile.mkdtemp(prefix="wkrawler_tor_")
        self.proxies: List[str] = []

    def start(self) -> List[str]:
        print(f"[*] Starting {self.instance_count} Tor instances for rotation...")
        for i in range(self.instance_count):
            socks_port = self.base_port + (i * 2)
            control_port = socks_port + 1
            data_dir = os.path.join(self.temp_dir, f"tor_{socks_port}")
            os.makedirs(data_dir, exist_ok=True)

            cmd = [
                "tor",
                "--SocksPort",
                str(socks_port),
                "--ControlPort",
                str(control_port),
                "--DataDirectory",
                data_dir,
                "--PidFile",
                os.path.join(data_dir, "tor.pid"),
                "--Log",
                "notice file " + os.path.join(data_dir, "tor.log"),
                "--CookieAuthentication",
                "0",
            ]

            try:
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                self.processes.append(proc)
                self.proxies.append(f"socks5://127.0.0.1:{socks_port}")
            except Exception as e:
                print(f"[!] Failed to start Tor on port {socks_port}: {e}")

        print(f"[*] Waiting for {len(self.processes)} Tor nodes to bootstrap...")

        bootstrapped_count = 0
        timeout = 60
        start_time = time.time()

        while (
            bootstrapped_count < len(self.processes)
            and (time.time() - start_time) < timeout
        ):
            bootstrapped_count = 0
            for i in range(len(self.processes)):
                socks_port = self.base_port + (i * 2)
                log_file = os.path.join(self.temp_dir, f"tor_{socks_port}", "tor.log")
                if os.path.exists(log_file):
                    with open(log_file, "r") as f:
                        if "Bootstrapped 100%" in f.read():
                            bootstrapped_count += 1

            if bootstrapped_count < len(self.processes):
                time.sleep(2)

        if bootstrapped_count < len(self.processes):
            print(
                f"[!] Only {bootstrapped_count}/{len(self.processes)} Tor nodes bootstrapped within {timeout}s."
            )
        else:
            print(f"[+] All {len(self.processes)} Tor nodes successfully bootstrapped.")

        return self.proxies

    def new_identity(self, proxy_url: str) -> bool:
        """Envia sinal SIGNAL NEWNYM para a porta de controle da instância Tor associada ao proxy."""
        try:
            port_str = proxy_url.split(":")[-1]
            socks_port = int(port_str)
            control_port = socks_port + 1

            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(("127.0.0.1", control_port))
            s.sendall(b'AUTHENTICATE ""\r\n')
            response = s.recv(1024).decode()

            if "250" in response:
                s.sendall(b"SIGNAL NEWNYM\r\n")
                resp_signal = s.recv(1024).decode()
                s.close()
                if "250" in resp_signal:
                    print(f"[+] Circuito Tor renovado com sucesso (Porta SOCKS: {socks_port})")
                    return True

            s.close()
        except Exception as e:
            print(f"[!] Falha ao solicitar nova identidade Tor para {proxy_url}: {e}")

        return False

    def stop(self):
        print("[*] Shutting down Tor instances...")
        for proc in self.processes:
            proc.terminate()

        time.sleep(1)

        for proc in self.processes:
            if proc.poll() is None:
                proc.kill()

        if os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir)
            except Exception:
                pass

tor_manager = TorManager()
