"""Asynchronous digital forensic and OSINT crawler pipeline (ISO/IEC 27037:2012).

Coordinates acquisition, visual screenshot capture, parsing and entity extraction,
file attachment downloads, and streaming cryptographic hashing.
"""

from __future__ import annotations

import asyncio
import logging
import os
from urllib.parse import urlparse

from playwright.async_api import ProxySettings

from src.core.graph import CrawlerGraph
from src.core.parser import HTMLParser
from src.engines.engine_factory import EngineFactory
from src.forensics.integrity import CaseIntegrityTracker
from src.forensics.pcap import PcapManager
from src.forensics.provenance import ProvenanceCollector
from src.interfaces.base_engine import ICrawlEngine
from src.utils.file_extractor import FileExtractor
from src.utils.forensics import ForensicUtils
from src.utils.proxy_manager import ProxyManager, proxy_manager as default_proxy_manager
from src.utils.security import SecurityUtils
from src.utils.tor_manager import TorManager, tor_manager as default_tor_manager

logger = logging.getLogger(__name__)


def _read_file(path: str) -> str:
    with open(path, encoding="utf-8", errors="ignore") as f:
        return f.read()


async def _async_exists(path: str | None) -> bool:
    if not path:
        return False
    return await asyncio.to_thread(os.path.exists, path)


class AsyncCrawler:
    """Asynchronous forensic crawler for DFIR and Tor onion investigations."""

    def __init__(
        self,
        root_url: str,
        max_depth: int = 2,
        max_concurrency: int = 5,
        parser_concurrency: int = 4,
        download_concurrency: int = 4,
        hasher_concurrency: int = 2,
        screenshot_concurrency: int = 4,
        proxy: str | None = None,
        engine: str = "native",
        profile: str = "desktop",
        keywords: list[str] | None = None,
        sign_key: str | None = None,
        key_dir: str | None = None,
        timeout: int = 60,
        pcap: bool = False,
        pcap_interface: str = "any",
        tsa_url: str | None = "http://timestamp.digicert.com",
        case_id: str | None = None,
        investigator_name: str | None = None,
        badge_id: str | None = None,
        agency: str | None = None,
        capture_screenshot: bool = False,
        regex_only: bool = False,
        engine_instance: ICrawlEngine | None = None,
        proxy_mgr: ProxyManager | None = None,
        tor_mgr: TorManager | None = None,
        graph_manager: CrawlerGraph | None = None,
        integrity_tracker: CaseIntegrityTracker | None = None,
    ) -> None:
        self.root_url = root_url.rstrip("/")
        parsed_root = urlparse(self.root_url)
        self.root_domain = parsed_root.netloc if parsed_root.netloc else ""

        self.max_depth = max_depth
        self.max_concurrency = max_concurrency
        self.parser_concurrency = parser_concurrency
        self.download_concurrency = download_concurrency
        self.hasher_concurrency = hasher_concurrency
        self.screenshot_concurrency = screenshot_concurrency

        self.engine = engine.lower()
        self.profile = profile
        self.keywords = keywords or []
        self.sign_key = sign_key
        self.key_dir = key_dir
        self.regex_only = regex_only
        HTMLParser.set_regex_only(regex_only)
        self.timeout = timeout
        self.pcap = pcap
        self.pcap_interface = pcap_interface
        self.tsa_url = tsa_url
        self.case_id = case_id
        self.investigator_name = investigator_name
        self.badge_id = badge_id
        self.agency = agency
        self.capture_screenshot = capture_screenshot
        self.pcap_manager: PcapManager | None = None

        self.proxy_manager = proxy_mgr or default_proxy_manager
        self.tor_manager = tor_mgr or default_tor_manager

        self.proxy = proxy
        if not self.proxy and self.root_domain.endswith(".onion"):
            self.proxy = "socks5://127.0.0.1:9050"

        self.case_paths = ProvenanceCollector.create_case_structure("reports", self.root_domain)
        self.cookie_jar_path = os.path.join(self.case_paths["cookies"], "cookies.txt")

        # Component initialization and fallbacks
        self.integrity_tracker = integrity_tracker or CaseIntegrityTracker(self.case_paths["evidence"])
        self.graph_manager = graph_manager or CrawlerGraph()

        # Engine instantiation via EngineFactory
        self.engine_client: ICrawlEngine = engine_instance or EngineFactory.create_engine(
            engine_type=self.engine,
            proxy=self.proxy,
            cookie_jar=self.cookie_jar_path,
            timeout=self.timeout,
            proxy_manager=self.proxy_manager,
        )

        # Clients for backwards compatibility
        self.native_client = self.engine_client
        self.playwright_client = self.engine_client

        # Queues
        self.crawl_queue: asyncio.Queue[tuple[str, str | None, int]] = asyncio.Queue()
        self.screenshot_queue: asyncio.Queue[tuple[str, str, str] | None] = asyncio.Queue()
        self.html_queue: asyncio.Queue[tuple[str, str | None, int, str, str, str, str | None]] = (
            asyncio.Queue()
        )
        self.attachment_queue: asyncio.Queue[tuple[str, str, str]] = asyncio.Queue()
        self.hashing_queue: asyncio.Queue[str] = asyncio.Queue()

        # Deduplication
        self.visited: set[str] = set()
        self.enqueued_urls: set[str] = set()
        self.downloaded_file_urls: set[str] = set()
        self.id_counter = 0

        # Concurrency & Pipeline Lifecycle
        self.active_fetches = 0
        self.active_parsers = 0
        self.crawl_done_event = asyncio.Event()
        self._lock = asyncio.Lock()

    def _check_pipeline_completion(self) -> None:
        """Check if all crawling and parsing tasks have completed."""
        if (
            self.crawl_queue.empty()
            and self.active_fetches == 0
            and self.html_queue.empty()
            and self.active_parsers == 0
        ):
            self.crawl_done_event.set()

    async def _fetch_worker(self) -> None:
        """Stage 1 worker: Network acquisition and web page retrieval."""
        user_agent = SecurityUtils.get_user_agent_for_profile(self.profile)
        while not self.crawl_done_event.is_set():
            try:
                item = await asyncio.wait_for(self.crawl_queue.get(), timeout=1.0)
            except TimeoutError:
                async with self._lock:
                    self._check_pipeline_completion()
                continue
            except asyncio.CancelledError:
                break

            url, parent, depth = item

            async with self._lock:
                if url in self.visited or depth > self.max_depth:
                    self.crawl_queue.task_done()
                    self._check_pipeline_completion()
                    continue

                self.visited.add(url)
                self.active_fetches += 1
                self.id_counter += 1
                req_id = f"{self.id_counter:04d}"

            print(f"[*] Acessando [{req_id}]: {url}")

            if self.engine in ("spa", "playwright"):
                body_filename = f"req_{req_id}_body_rendered.html"
                trace_filename = f"req_{req_id}_trace.har"
                screenshot_filename = f"req_{req_id}_screenshot.png"
            else:
                body_filename = f"req_{req_id}_body.html"
                trace_filename = f"req_{req_id}_trace.txt"
                screenshot_filename = f"req_{req_id}_screenshot.png" if self.capture_screenshot else None

            body_path = os.path.join(self.case_paths["evidence"], body_filename)
            trace_path = os.path.join(self.case_paths["evidence"], trace_filename)
            screenshot_path = (
                os.path.join(self.case_paths["evidence"], screenshot_filename)
                if screenshot_filename
                else None
            )

            try:
                res = await self.engine_client.capture(
                    url=url,
                    body_path=body_path,
                    trace_path=trace_path,
                    user_agent=user_agent,
                    screenshot_path=screenshot_path if self.engine in ("spa", "playwright") else None,
                )

                if res and res.get("is_blocked") and self.proxy:
                    print(f"[!] Bloqueio/Timeout detectado no Tor ({url}). Solicitando novo circuito Tor...")
                    if self.tor_manager:
                        self.tor_manager.new_identity(res.get("current_proxy") or self.proxy)
                    await asyncio.sleep(2)
                    res = await self.engine_client.capture(
                        url=url,
                        body_path=body_path,
                        trace_path=trace_path,
                        user_agent=user_agent,
                    )

                if self.engine not in ("spa", "playwright") and self.capture_screenshot and screenshot_path:
                    parsed_url = urlparse(url)
                    ext = os.path.splitext(parsed_url.path.lower())[1]
                    if ext not in FileExtractor.TARGET_EXTENSIONS:
                        await self.screenshot_queue.put((url, req_id, screenshot_path))

                if res and (res.get("status") == "error" or res.get("returncode", 0) != 0):
                    err_msg = (
                        res.get("stderr") or res.get("error") or res.get("message") or "Falha de conexão"
                    )
                    print(f"[!] Aviso/Erro ao capturar {url}: {err_msg}")

                # Dispatch generated files to streaming hashing queue (Stage 4)
                if await _async_exists(body_path):
                    await self.hashing_queue.put(body_path)
                if await _async_exists(trace_path):
                    await self.hashing_queue.put(trace_path)
                if (
                    self.engine in ("spa", "playwright")
                    and screenshot_path
                    and await _async_exists(screenshot_path)
                ):
                    await self.hashing_queue.put(screenshot_path)

                # Dispatch HTML payload for processing
                await self.html_queue.put(
                    (url, parent, depth, req_id, body_path, trace_path, screenshot_path)
                )

            except Exception as err:
                logger.exception("Erro inesperado na requisição de %s: %s", url, err)
                print(f"[!] Erro inesperado na requisição de {url}: {err}")
            finally:
                async with self._lock:
                    self.active_fetches -= 1
                    self._check_pipeline_completion()
                self.crawl_queue.task_done()

    async def _parser_worker(self) -> None:
        """Stage 2 worker: Forensic entity extraction and link discovery."""
        while not (self.crawl_done_event.is_set() and self.html_queue.empty()):
            try:
                item = await asyncio.wait_for(self.html_queue.get(), timeout=1.0)
            except TimeoutError:
                async with self._lock:
                    self._check_pipeline_completion()
                continue
            except asyncio.CancelledError:
                break

            url, parent, depth, req_id, body_path, trace_path, screenshot_path = item

            async with self._lock:
                self.active_parsers += 1

            try:
                html_sha256 = (
                    ForensicUtils.calculate_sha256(body_path) if await _async_exists(body_path) else None
                )
                trace_sha256 = (
                    ForensicUtils.calculate_sha256(trace_path) if await _async_exists(trace_path) else None
                )

                if not await _async_exists(body_path) or not HTMLParser.is_html_or_text_file(body_path):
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
                    if screenshot_path and await _async_exists(screenshot_path):
                        page_data.screenshot_path = screenshot_path
                    self.graph_manager.add_node(page_data)
                else:
                    html_content = await asyncio.to_thread(_read_file, body_path)

                    page_data = await asyncio.to_thread(
                        HTMLParser.parse,
                        url=url,
                        html=html_content,
                        parent_url=parent,
                        depth=depth,
                        root_domain=self.root_domain,
                        keywords=self.keywords,
                        engine_used=self.engine,
                        html_sha256=html_sha256,
                        trace_sha256=trace_sha256,
                    )
                    if screenshot_path and await _async_exists(screenshot_path):
                        page_data.screenshot_path = screenshot_path

                    file_urls = FileExtractor.extract_file_urls(url, page_data.related_links)
                    for f_url in file_urls:
                        async with self._lock:
                            if f_url not in self.downloaded_file_urls:
                                self.downloaded_file_urls.add(f_url)
                                await self.attachment_queue.put((url, req_id, f_url))

                    self.graph_manager.add_node(page_data)

                    total_ids = (
                        len(page_data.cpfs)
                        + len(page_data.ssns)
                        + len(page_data.dnis)
                        + len(page_data.codice_fiscale)
                        + len(page_data.ninos)
                        + len(page_data.snils)
                        + len(page_data.inns)
                    )
                    total_crypto = (
                        len(page_data.btc_wallets)
                        + len(page_data.eth_wallets)
                        + len(page_data.sol_wallets)
                        + len(page_data.doge_wallets)
                        + len(page_data.xmr_wallets)
                        + len(page_data.trx_wallets)
                        + len(page_data.ltc_wallets)
                        + len(page_data.xrp_wallets)
                    )
                    print(
                        f"[+] Capturado [{req_id}]: {url} | "
                        f"Emails:{len(page_data.emails)} Nomes:{len(page_data.names)} "
                        f"IDs(CPF/SSN/etc):{total_ids} Cripto:{total_crypto} "
                        f"PGP:{len(page_data.pgp_keys)} Onion:{len(page_data.onion_addresses)} "
                        f"Termos:{sum(page_data.found_terms.values())} "
                        f"Anexos Detectados:{len(file_urls)}"
                    )

                    if depth + 1 <= self.max_depth:
                        for link in page_data.links:
                            parsed_link = urlparse(link)
                            ext = os.path.splitext(parsed_link.path.lower())[1]
                            if ext in FileExtractor.TARGET_EXTENSIONS:
                                continue
                            async with self._lock:
                                if link not in self.visited and link not in self.enqueued_urls:
                                    self.enqueued_urls.add(link)
                                    await self.crawl_queue.put((link, url, depth + 1))

            except Exception as err:
                logger.exception("Erro no parsing de %s: %s", url, err)
                print(f"[!] Erro no parsing de {url}: {err}")
            finally:
                async with self._lock:
                    self.active_parsers -= 1
                    self._check_pipeline_completion()
                self.html_queue.task_done()

    async def _attachment_worker(self) -> None:
        """Stage 3 worker: Concurrent attachment download and metadata extraction (ExifTool)."""
        user_agent = SecurityUtils.get_user_agent_for_profile(self.profile)
        while True:
            try:
                item = await asyncio.wait_for(self.attachment_queue.get(), timeout=1.0)
            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            page_url, req_id, file_url = item
            try:
                current_download_proxy = self.proxy_manager.get_proxy(self.proxy)
                print(
                    f"[*] Baixando anexo para análise pericial EXIF ({file_url}) "
                    f"via proxy isolado: {current_download_proxy or 'Nativo'}"
                )

                file_res = await FileExtractor.download_and_extract(
                    file_url=file_url,
                    files_dir=self.case_paths["files"],
                    request_id=req_id,
                    proxy=current_download_proxy,
                    user_agent=user_agent,
                    cookie_jar=self.cookie_jar_path,
                )

                self.graph_manager.add_attachment_metadata(page_url, file_res)

                if file_res.get("status") == "download_failed":
                    err_msg = file_res.get("error", "").strip() or "Erro desconhecido"
                    print(f"[!] Falha no download do anexo ({file_url}): {err_msg}")
                else:
                    print(f"[+] Anexo e metadados EXIF salvos com sucesso: {file_res.get('filename')}")

                if file_res.get("file_path") and await _async_exists(file_res["file_path"]):
                    await self.hashing_queue.put(file_res["file_path"])
                if file_res.get("exif_json_path") and await _async_exists(file_res["exif_json_path"]):
                    await self.hashing_queue.put(file_res["exif_json_path"])

            except Exception as err:
                logger.exception("Erro ao processar anexo %s: %s", file_url, err)
                print(f"[!] Erro ao processar anexo {file_url}: {err}")
            finally:
                self.attachment_queue.task_done()

    async def _screenshot_worker(self, worker_id: int) -> None:
        """Stage 1B worker: Visual screenshot capture using isolated browser instances."""
        from playwright.async_api import async_playwright

        recycle_interval = 25
        browser_args = [
            "--disable-blink-features=AutomationControlled",
            "--no-sandbox",
            "--disable-webrtc",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-background-timer-throttling",
            "--disable-backgrounding-occluded-windows",
            "--disable-renderer-backgrounding",
        ]

        current_proxy = self.proxy_manager.get_proxy(self.proxy)
        proxy_config: ProxySettings | None = {"server": current_proxy} if current_proxy else None
        worker_args = list(browser_args)
        if current_proxy and ".onion" in self.root_url:
            worker_args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")

        should_stop = False
        while not should_stop:
            try:
                item = await self.screenshot_queue.get()
            except asyncio.CancelledError:
                break

            if item is None:
                self.screenshot_queue.task_done()
                break

            try:
                async with async_playwright() as p:
                    browser = await p.chromium.launch(headless=True, proxy=proxy_config, args=worker_args)

                    captures_in_cycle = 0
                    current_item = item

                    while current_item is not None:
                        if current_item is None:
                            should_stop = True
                            self.screenshot_queue.task_done()
                            break

                        url, req_id, screenshot_path = current_item
                        try:
                            parsed = urlparse(url)
                            ext = os.path.splitext(parsed.path.lower())[1]
                            if ext in FileExtractor.TARGET_EXTENSIONS:
                                print(
                                    f"[*] [Screenshot Worker {worker_id + 1}] "
                                    f"Ignorando anexo binário para captura de tela: {url}"
                                )
                            elif not await _async_exists(screenshot_path):
                                print(
                                    f"[*] [Screenshot Worker {worker_id + 1}] "
                                    f"Capturando tela em [{req_id}] ({url})..."
                                )
                                user_agent = SecurityUtils.get_random_user_agent()
                                context = await browser.new_context(
                                    user_agent=user_agent,
                                    ignore_https_errors=True,
                                    viewport={"width": 1920, "height": 1080},
                                    locale="en-US",
                                    timezone_id="UTC",
                                    service_workers="block",
                                    accept_downloads=False,
                                )
                                page = await context.new_page()
                                page.on("download", lambda d: asyncio.create_task(d.cancel()))
                                try:
                                    await page.goto(url, wait_until="domcontentloaded", timeout=15000)
                                    await asyncio.sleep(0.3)
                                    await page.screenshot(path=screenshot_path, full_page=True)
                                    print(
                                        f"[+] [Screenshot Worker {worker_id + 1}] "
                                        f"Screenshot salvo: req_{req_id}_screenshot.png"
                                    )
                                    await self.hashing_queue.put(screenshot_path)
                                except Exception as e:
                                    logger.warning("Falha ao capturar screenshot de %s: %s", url, e)
                                    print(
                                        f"[!] [Screenshot Worker {worker_id + 1}] "
                                        f"Falha ao capturar screenshot de {url}: {e}"
                                    )
                                finally:
                                    try:
                                        await page.close()
                                    except Exception:
                                        pass
                                    try:
                                        await context.close()
                                    except Exception:
                                        pass
                        except Exception as e:
                            logger.exception("Erro no contexto do browser: %s", e)
                            print(f"[!] [Screenshot Worker {worker_id + 1}] Erro no contexto do browser: {e}")
                        finally:
                            self.screenshot_queue.task_done()

                        captures_in_cycle += 1
                        if captures_in_cycle >= recycle_interval:
                            break

                        try:
                            current_item = await asyncio.wait_for(self.screenshot_queue.get(), timeout=1.0)
                            if current_item is None:
                                should_stop = True
                                self.screenshot_queue.task_done()
                                break
                        except (TimeoutError, asyncio.CancelledError):
                            current_item = None
                            break

                    try:
                        await browser.close()
                    except Exception:
                        pass

                    if current_proxy and self.tor_manager:
                        try:
                            self.tor_manager.new_identity(current_proxy)
                        except Exception as err:
                            logger.debug("Failed requesting new Tor identity on recycle: %s", err)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.exception("Erro na instância do navegador: %s", e)
                print(f"[!] [Screenshot Worker {worker_id + 1}] Erro na instância do navegador: {e}")

    async def _hasher_worker(self) -> None:
        """Stage 4 worker: Streaming cryptographic integrity hashing."""
        while True:
            try:
                file_path = await asyncio.wait_for(self.hashing_queue.get(), timeout=1.0)
            except TimeoutError:
                continue
            except asyncio.CancelledError:
                break

            try:
                if file_path and await _async_exists(file_path):
                    if not self.integrity_tracker.is_file_hashed(file_path):
                        await asyncio.to_thread(self.integrity_tracker.add_file, file_path)
            except Exception as err:
                logger.exception("Erro ao calcular hash de %s: %s", file_path, err)
                print(f"[!] Erro ao calcular hash de {file_path}: {err}")
            finally:
                self.hashing_queue.task_done()

    async def run(self) -> None:
        """Execute the full forensic crawl pipeline concurrently."""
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
        metadata["regex_only"] = self.regex_only
        metadata["keywords"] = self.keywords
        metadata["proxy_configured"] = self.proxy
        metadata["pcap_enabled"] = self.pcap
        metadata["pcap_interface"] = self.pcap_interface if self.pcap else None
        metadata["tsa_url"] = self.tsa_url
        metadata["screenshot_enabled"] = self.capture_screenshot
        metadata["pipeline_architecture"] = {
            "fetch_concurrency": self.max_concurrency,
            "parser_concurrency": self.parser_concurrency,
            "download_concurrency": self.download_concurrency,
            "screenshot_concurrency": self.screenshot_concurrency if self.capture_screenshot else 0,
            "hasher_concurrency": self.hasher_concurrency,
        }
        ProvenanceCollector.save_metadata(self.case_paths["root"], metadata)

        pcap_file = None
        if self.pcap:
            pcap_file = os.path.join(self.case_paths["evidence"], "capture.pcap")
            self.pcap_manager = PcapManager(pcap_file, self.pcap_interface)
            await self.pcap_manager.start()

        self.enqueued_urls.add(self.root_url)
        await self.crawl_queue.put((self.root_url, None, 0))

        fetch_tasks = [asyncio.create_task(self._fetch_worker()) for _ in range(self.max_concurrency)]
        parser_tasks = [asyncio.create_task(self._parser_worker()) for _ in range(self.parser_concurrency)]
        attachment_tasks = [
            asyncio.create_task(self._attachment_worker()) for _ in range(self.download_concurrency)
        ]
        screenshot_tasks: list[asyncio.Task[None]] = []
        if self.capture_screenshot and self.engine not in ("spa", "playwright"):
            screenshot_tasks = [
                asyncio.create_task(self._screenshot_worker(i)) for i in range(self.screenshot_concurrency)
            ]
        hasher_tasks = [asyncio.create_task(self._hasher_worker()) for _ in range(self.hasher_concurrency)]

        try:
            print("[DEBUG] Aguardando crawl_done_event...")
            await self.crawl_done_event.wait()
            print("[DEBUG] crawl_done_event set! Aguardando crawl_queue.join()...")
            await self.crawl_queue.join()
            print("[DEBUG] crawl_queue joined! Aguardando html_queue.join()...")
            await self.html_queue.join()
            print("[DEBUG] html_queue joined! Encerrando fetch e parser tasks...")

            for t in fetch_tasks + parser_tasks:
                t.cancel()
            await asyncio.gather(*fetch_tasks, *parser_tasks, return_exceptions=True)
            print("[DEBUG] fetch e parser tasks encerradas! Aguardando attachment_queue.join()...")

            await self.attachment_queue.join()
            print("[DEBUG] attachment_queue joined! Encerrando attachment tasks...")
            for t in attachment_tasks:
                t.cancel()
            await asyncio.gather(*attachment_tasks, return_exceptions=True)
            print("[DEBUG] attachment tasks encerradas!")

            if screenshot_tasks:
                print("[DEBUG] Aguardando screenshot_queue.join()...")
                await self.screenshot_queue.join()
                print("[DEBUG] screenshot_queue joined! Encerrando screenshot tasks...")
                for _ in screenshot_tasks:
                    await self.screenshot_queue.put(None)
                await self.screenshot_queue.join()
                try:
                    await asyncio.wait_for(
                        asyncio.gather(*screenshot_tasks, return_exceptions=True),
                        timeout=10.0,
                    )
                except TimeoutError:
                    print("[!] Timeout ao encerrar screenshot tasks, forçando cancelamento...")
                    for t in screenshot_tasks:
                        t.cancel()
                    await asyncio.gather(*screenshot_tasks, return_exceptions=True)
                print("[DEBUG] screenshot tasks encerradas!")

        finally:
            if self.pcap_manager:
                await self.pcap_manager.stop()
                if pcap_file and await _async_exists(pcap_file):
                    await self.hashing_queue.put(pcap_file)

            print("[DEBUG] Aguardando hashing_queue.join()...")
            await self.hashing_queue.join()
            print("[DEBUG] hashing_queue joined! Encerrando hasher tasks...")
            for t in hasher_tasks:
                t.cancel()
            await asyncio.gather(*hasher_tasks, return_exceptions=True)
            print("[DEBUG] hasher tasks encerradas!")

        seal_info = ForensicUtils.seal_integrity_manifest(
            self.case_paths["evidence"], self.sign_key, self.tsa_url, self.integrity_tracker, self.key_dir
        )

        print(f"\n[*] Investigação e captura concluídas. {len(self.visited)} URLs visitadas.")
        m_hash = str(seal_info.get("manifest_sha256") or "")
        print(f"[*] Selamento Criptográfico: {seal_info.get('signature_alg')} - Hash: {m_hash[:16]}...")
        if seal_info.get("private_key_path"):
            print(f"[*] Chave privada Ed25519 gravada FORA da pasta de evidências: {seal_info['private_key_path']}")
        print(f"[*] Pasta do Caso Preservada em: {self.case_paths['root']}")
