import asyncio
import os
from typing import List, Optional, Set
from urllib.parse import urlparse

from src.core.curl_native_client import DFIRNativeCurlClient
from src.core.graph import CrawlerGraph
from src.core.parser import HTMLParser
from src.core.playwright_client import DFIRPlaywrightClient
from src.utils.file_extractor import FileExtractor
from src.utils.forensics import ForensicUtils, PcapManager, CaseIntegrityTracker
from src.utils.proxy_manager import proxy_manager
from src.utils.security import SecurityUtils
from src.utils.tor_manager import tor_manager


class AsyncCrawler:
    """
    Crawler assíncrono pericial especializado em investigações DFIR e Dark Net (Tor .onion).
    Focado em rigor pericial e conformidade com as diretrizes técnicas da norma ISO/IEC 27037:2012.
    """
    def __init__(
        self,
        root_url: str,
        max_depth: int = 2,
        max_concurrency: int = 5,
        proxy: Optional[str] = None,
        engine: str = "native",
        profile: str = "desktop",
        keywords: Optional[List[str]] = None,
        sign_key: Optional[str] = None,
        timeout: int = 60,
        pcap: bool = False,
        pcap_interface: str = "any",
        tsa_url: Optional[str] = "http://timestamp.digicert.com",
        case_id: Optional[str] = None,
        investigator_name: Optional[str] = None,
        badge_id: Optional[str] = None,
        agency: Optional[str] = None,
        capture_screenshot: bool = False,
    ):
        self.root_url = root_url.rstrip("/")
        parsed_root = urlparse(self.root_url)
        self.root_domain = parsed_root.netloc if parsed_root.netloc else ""

        self.max_depth = max_depth
        self.max_concurrency = max_concurrency
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.visited: Set[str] = set()
        self.queue = asyncio.Queue()
        self.graph_manager = CrawlerGraph()
        self.engine = engine.lower()
        self.profile = profile
        self.keywords = keywords or []
        self.sign_key = sign_key
        self.timeout = timeout
        self.pcap = pcap
        self.pcap_interface = pcap_interface
        self.tsa_url = tsa_url
        self.case_id = case_id
        self.investigator_name = investigator_name
        self.badge_id = badge_id
        self.agency = agency
        self.capture_screenshot = capture_screenshot
        self.pcap_manager: Optional[PcapManager] = None

        self.proxy = proxy
        if not self.proxy and self.root_domain.endswith(".onion"):
            self.proxy = "socks5://127.0.0.1:9050"

        self.case_paths = ForensicUtils.create_case_structure("reports", self.root_domain)
        self.cookie_jar_path = os.path.join(self.case_paths["cookies"], "cookies.txt")
        self.integrity_tracker = CaseIntegrityTracker(self.case_paths["evidence"])

        # Clients de Captura Pericial
        self.native_client = DFIRNativeCurlClient(
            proxy=self.proxy, cookie_jar=self.cookie_jar_path, timeout=self.timeout
        )
        self.playwright_client = DFIRPlaywrightClient(
            proxy=self.proxy, cookie_jar=self.cookie_jar_path, timeout=self.timeout
        )

        self.id_counter = 0

    async def _process_url(self, url: str, parent: str, depth: int):
        if url in self.visited or depth > self.max_depth:
            return

        self.visited.add(url)
        self.id_counter += 1
        request_id = f"{self.id_counter:04d}"

        print(f"[*] Acessando [{request_id}]: {url}")

        if self.engine == "spa":
            body_filename = f"req_{request_id}_body_rendered.html"
            trace_filename = f"req_{request_id}_trace.har"
            screenshot_filename = f"req_{request_id}_screenshot.png"
        else:
            body_filename = f"req_{request_id}_body.html"
            trace_filename = f"req_{request_id}_trace.txt"
            screenshot_filename = f"req_{request_id}_screenshot.png" if self.capture_screenshot else None

        body_path = os.path.join(self.case_paths["evidence"], body_filename)
        trace_path = os.path.join(self.case_paths["evidence"], trace_filename)
        screenshot_path = (
            os.path.join(self.case_paths["evidence"], screenshot_filename)
            if screenshot_filename
            else None
        )

        user_agent = SecurityUtils.get_user_agent_for_profile(self.profile)

        async with self.semaphore:
            if self.engine == "spa":
                res = await self.playwright_client.capture(
                    url, body_path, trace_path, user_agent, screenshot_path
                )
            else:
                # Motor 'native' (ou padrão 'curl'): /usr/bin/curl com --trace-ascii --trace-time
                res = await self.native_client.capture(url, body_path, trace_path, user_agent)
                if res and res.get("is_blocked") and self.proxy:
                    print(f"[!] Bloqueio/Timeout detectado no Tor ({url}). Solicitando novo circuito Tor...")
                    tor_manager.new_identity(res.get("current_proxy") or self.proxy)
                    await asyncio.sleep(2)
                    res = await self.native_client.capture(url, body_path, trace_path, user_agent)

                # Fixação visual opcional no motor nativo via headless snapshot
                if self.capture_screenshot and screenshot_path and not os.path.exists(screenshot_path):
                    print(f"[*] Capturando fixação visual (screenshot) em [{request_id}]...")
                    await self.playwright_client.take_screenshot(url, screenshot_path, user_agent)

            if res and (res.get("status") == "error" or res.get("returncode", 0) != 0):
                print(f"[!] Aviso/Erro ao capturar {url}: {res.get('stderr') or res.get('error') or 'Falha de conexão'}")

        if os.path.exists(body_path):
            await self.integrity_tracker.add_file_async(body_path)
            if os.path.exists(trace_path):
                await self.integrity_tracker.add_file_async(trace_path)
            if screenshot_path and os.path.exists(screenshot_path):
                await self.integrity_tracker.add_file_async(screenshot_path)

            html_sha256 = ForensicUtils.calculate_sha256(body_path)
            trace_sha256 = ForensicUtils.calculate_sha256(trace_path) if os.path.exists(trace_path) else None

            if not HTMLParser.is_html_or_text_file(body_path):
                print(f"[!] Conteúdo binário detectado em {url} via Magic Bytes. Pulando parsing HTML.")
                page_data = HTMLParser.parse(
                    url=url,
                    html="",
                    parent_url=parent,
                    depth=depth,
                    root_domain=self.root_domain,
                    keywords=self.keywords,
                    engine_used=self.engine,
                    html_sha256=html_sha256,
                    trace_sha256=trace_sha256,
                )
                if screenshot_path and os.path.exists(screenshot_path):
                    page_data.screenshot_path = screenshot_path
                self.graph_manager.add_node(page_data)
                return

            with open(body_path, "r", encoding="utf-8", errors="ignore") as f:
                html = f.read()

            page_data = HTMLParser.parse(
                url=url,
                html=html,
                parent_url=parent,
                depth=depth,
                root_domain=self.root_domain,
                keywords=self.keywords,
                engine_used=self.engine,
                html_sha256=html_sha256,
                trace_sha256=trace_sha256,
            )
            if screenshot_path and os.path.exists(screenshot_path):
                page_data.screenshot_path = screenshot_path

            # Download pericial de anexos com isolamento Tor
            current_download_proxy = proxy_manager.get_proxy(self.proxy)
            file_urls = FileExtractor.extract_file_urls(url, page_data.related_links)
            for f_url in file_urls:
                print(f"[*] Baixando anexo para análise pericial EXIF ({f_url}) via proxy isolado: {current_download_proxy or 'Nativo'}")
                file_res = await FileExtractor.download_and_extract(
                    file_url=f_url,
                    files_dir=self.case_paths["files"],
                    request_id=request_id,
                    proxy=current_download_proxy,
                    user_agent=user_agent,
                    cookie_jar=self.cookie_jar_path,
                )
                page_data.downloaded_files_metadata.append(file_res)
                if file_res.get("file_path") and os.path.exists(file_res["file_path"]):
                    await self.integrity_tracker.add_file_async(file_res["file_path"])
                if file_res.get("exif_json_path") and os.path.exists(file_res["exif_json_path"]):
                    await self.integrity_tracker.add_file_async(file_res["exif_json_path"])

            self.graph_manager.add_node(page_data)

            print(
                f"[+] Capturado [{request_id}]: {url} | "
                f"Emails:{len(page_data.emails)} Nomes:{len(page_data.names)} "
                f"BTC:{len(page_data.btc_wallets)} ETH:{len(page_data.eth_wallets)} "
                f"XMR:{len(page_data.xmr_wallets)} TRX:{len(page_data.trx_wallets)} "
                f"PGP:{len(page_data.pgp_keys)} Onion:{len(page_data.onion_addresses)} "
                f"Termos:{sum(page_data.found_terms.values())} "
                f"Anexos:{len(page_data.downloaded_files_metadata)}"
            )

            for link in page_data.links:
                if link not in self.visited:
                    await self.queue.put((link, url, depth + 1))

    async def worker(self):
        try:
            while True:
                url, parent, depth = await self.queue.get()
                try:
                    await self._process_url(url, parent, depth)
                finally:
                    self.queue.task_done()
        except asyncio.CancelledError:
            pass

    async def run(self):
        # Executar teste Pre-Flight de IP / Tor Egress
        use_tor_proxy = self.proxy
        print("\n[*] Executando Teste Pre-Flight de Saída de Rede e Anonimato...")
        preflight_info = await ForensicUtils.check_tor_egress_ip(use_tor_proxy)

        metadata = await ForensicUtils.get_curl_metadata(
            case_id=self.case_id,
            investigator_name=self.investigator_name,
            badge_id=self.badge_id,
            agency=self.agency,
            preflight_info=preflight_info,
        )
        metadata["root_url"] = self.root_url
        metadata["max_depth"] = self.max_depth
        metadata["selected_engine"] = self.engine
        metadata["profile"] = self.profile
        metadata["keywords"] = self.keywords
        metadata["proxy_configured"] = self.proxy
        metadata["pcap_enabled"] = self.pcap
        metadata["pcap_interface"] = self.pcap_interface if self.pcap else None
        metadata["tsa_url"] = self.tsa_url
        metadata["screenshot_enabled"] = self.capture_screenshot
        ForensicUtils.save_metadata(self.case_paths["root"], metadata)

        # Inicialização opcional da captura PCAP via tcpdump
        pcap_file = None
        if self.pcap:
            pcap_file = os.path.join(self.case_paths["evidence"], "capture.pcap")
            self.pcap_manager = PcapManager(pcap_file, self.pcap_interface)
            await self.pcap_manager.start()

        try:
            await self.queue.put((self.root_url, None, 0))
            workers = [asyncio.create_task(self.worker()) for _ in range(self.max_concurrency)]

            await self.queue.join()
            for w in workers:
                w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
        finally:
            if self.pcap_manager:
                await self.pcap_manager.stop()
                if pcap_file and os.path.exists(pcap_file):
                    await self.integrity_tracker.add_file_async(pcap_file)

        # Selamento Criptográfico Final do Manifesto (Assinatura Assimétrica Ed25519 + Carimbo do Tempo TSA RFC 3161)
        seal_info = ForensicUtils.seal_integrity_manifest(
            self.case_paths["evidence"], self.sign_key, self.tsa_url, self.integrity_tracker
        )

        print(f"\n[*] Investigação e captura concluídas. {len(self.visited)} URLs visitadas.")
        print(f"[*] Selamento Criptográfico: {seal_info.get('signature_alg')} - Hash: {seal_info.get('manifest_sha256')[:16]}...")
        print(f"[*] Pasta do Caso Preservada em: {self.case_paths['root']}")

