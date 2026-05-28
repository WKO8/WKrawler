import asyncio
from urllib.parse import urlparse
from typing import Set, Optional
from playwright.async_api import async_playwright
from src.core.graph import CrawlerGraph
from src.core.parser import HTMLParser

class AsyncCrawler:
    def __init__(self, root_url: str, max_depth: int = 3, max_concurrency: int = 5, proxy: Optional[str] = None):
        self.root_url = root_url.rstrip('/')
        parsed_root = urlparse(self.root_url)
        self.root_domain = parsed_root.netloc if parsed_root.netloc else ""
        
        self.max_depth = max_depth
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.visited: Set[str] = set()
        self.queue = asyncio.Queue()
        self.graph_manager = CrawlerGraph()
        
        # Configuração de Proxy (Tor por exemplo)
        self.proxy = proxy
        if not self.proxy and self.root_domain.endswith('.onion'):
            # Default para Tor se for .onion e nenhum proxy for passado
            self.proxy = "socks5://127.0.0.1:9050"

    async def _fetch_with_playwright(self, browser_context, url: str) -> str:
        async with self.semaphore:
            page = await browser_context.new_page()
            try:
                await page.route("**/*.{png,jpg,jpeg,gif,svg,css,woff2}", lambda route: route.abort())
                # Timeout maior para rede Tor que costuma ser mais lenta
                timeout = 60000 if self.proxy else 25000
                response = await page.goto(url, wait_until="domcontentloaded", timeout=timeout)
                
                if not response: return ""
                
                # Aguarda scripts dinâmicos
                await asyncio.sleep(2)
                await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
                await asyncio.sleep(1)
                
                return await page.content()
            except Exception:
                return ""
            finally:
                await page.close()

    async def _process_url(self, browser_context, url: str, parent: str, depth: int):
        if url in self.visited or depth > self.max_depth:
            return

        self.visited.add(url)
        print(f"[*] Acessando: {url}")
        
        html = await self._fetch_with_playwright(browser_context, url)
        if html:
            page_data = HTMLParser.parse(url, html, parent, depth, self.root_domain)
            self.graph_manager.add_node(page_data)
            print(f"[+] Capturado: {url} | E:{len(page_data.emails)} N:{len(page_data.names)} T:{sum(page_data.found_terms.values())}")

            for link in page_data.links:
                if link not in self.visited:
                    await self.queue.put((link, url, depth + 1))

    async def worker(self, browser_context):
        try:
            while True:
                url, parent, depth = await self.queue.get()
                try:
                    await self._process_url(browser_context, url, parent, depth)
                finally:
                    self.queue.task_done()
        except asyncio.CancelledError:
            pass

    async def run(self):
        async with async_playwright() as p:
            launch_args = []
            proxy_config = None
            
            if self.proxy:
                proxy_config = {"server": self.proxy}
                # Garante que o DNS também seja resolvido via Proxy para evitar leaks e permitir .onion
                launch_args.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
            
            browser = await p.chromium.launch(
                headless=True, 
                proxy=proxy_config,
                args=launch_args
            )
            
            context = await browser.new_context(
                ignore_https_errors=True,
                user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
            )

            await self.queue.put((self.root_url, None, 0))
            workers = [asyncio.create_task(self.worker(context)) for _ in range(5)]
            
            await self.queue.join()
            for w in workers: w.cancel()
            await asyncio.gather(*workers, return_exceptions=True)
            await browser.close()
            
        print(f"[*] Crawling finalizado. {len(self.visited)} URLs visitadas.")
