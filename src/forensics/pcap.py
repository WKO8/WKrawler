"""PCAP Packet Capture Manager via tcpdump."""

from __future__ import annotations

import asyncio
import logging

logger = logging.getLogger(__name__)


class PcapManager:
    """Módulo de captura bruta de pacotes de rede (PCAP) utilizando tcpdump.

    Garante o registro completo da camada de transporte (TCP/IP e handshakes TLS)
    em conformidade com a ISO/IEC 27037.
    """

    def __init__(self, output_pcap_path: str, interface: str = "any") -> None:
        self.output_pcap_path = output_pcap_path
        self.interface = interface
        self.process: asyncio.subprocess.Process | None = None

    async def start(self) -> bool:
        """Start tcpdump background process."""
        cmd = ["tcpdump", "-i", self.interface, "-w", self.output_pcap_path, "-U", "-n"]
        try:
            self.process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
            await asyncio.sleep(0.5)
            if self.process.returncode is not None:
                _, stderr = await self.process.communicate()
                err_msg = stderr.decode("utf-8", errors="ignore").strip()
                logger.error("tcpdump falhou ao iniciar: %s", err_msg)
                print(f"[!] tcpdump falhou ao iniciar: {err_msg}")
                return False
            logger.info("Captura bruta de pacotes iniciada (PCAP: %s)", self.output_pcap_path)
            print(f"[+] Captura bruta de pacotes iniciada (PCAP: {self.output_pcap_path})")
            return True
        except (OSError, FileNotFoundError) as err:
            logger.warning("tcpdump executable not found or inaccessible: %s", err)
            print(f"[!] Erro ao iniciar captura PCAP via tcpdump: {err}")
            return False
        except Exception as err:
            logger.exception("Unexpected error starting tcpdump: %s", err)
            print(f"[!] Erro ao iniciar captura PCAP via tcpdump: {err}")
            return False

    async def stop(self) -> None:
        """Terminate tcpdump capture safely."""
        if self.process and self.process.returncode is None:
            try:
                self.process.terminate()
                try:
                    await asyncio.wait_for(self.process.wait(), timeout=3.0)
                except TimeoutError:
                    self.process.kill()
                logger.info("Captura de pacotes finalizada: %s", self.output_pcap_path)
                print(f"[+] Captura de pacotes finalizada e preservada em: {self.output_pcap_path}")
            except ProcessLookupError:
                pass
            except Exception as err:
                logger.exception("Erro ao encerrar tcpdump: %s", err)
                print(f"[!] Erro ao encerrar tcpdump: {err}")
