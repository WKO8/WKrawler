import asyncio
from urllib.parse import urlparse
from typing import Set, Optional, Dict
import os
import json

from src.core.curl_client import DFIRCurlClient
from src.core.playwright_client import DFIRPlaywrightClient
from src.core.graph import CrawlerGraph
from src.core.parser import HTMLParser
from src.utils.forensics import ForensicUtils

class AsyncCrawler:
    def __init__(self, root_url: str, max_depth: int = 3, max_concurrency: int = 5, proxy: Optional[str] = None, engine: str = "curl"): 
        self.root_url = root_url.rstrip("/")
        parsed_root = urlparse(self.root_url)
        self.root_domain = parsed_root.netloc if parsed_root.netloc else ""
        
        self.max_depth = max_depth
        self.semaphore = asyncio.Semaphore(max_concurrency)
        self.visited: Set[str] = set()
        self.queue = asyncio.Queue()
        self.graph_manager = CrawlerGraph()
        self.engine = engine
        
        self.proxy = proxy
        if not self.proxy and self.root_domain.endswith(".onion"):
            self.proxy = "socks5://127.0.0.1:9050"
        
        self.case_paths = ForensicUtils.create_case_structure("reports", self.root_domain)
        if self.engine == "curl":
            self.curl_client = DFIRCurlClient(proxy=self.proxy, cookie_jar=os.path.join(self.case_paths["cookies"], "cookies.txt"))
        else:
            # Placeholder for Playwright Client
            self.curl_client = DFIRPlaywrightClient(proxy=self.proxy, cookie_jar=os.path.join(self.case_paths["cookies"], "cookies.txt"))
        self.id_counter = 0

    async def _process_url(self, url: str, parent: str, depth: int):
        if url in self.visited or depth > self.max_depth:
            return

        self.visited.add(url)
        self.id_counter += 1
        request_id = f"{self.id_counter:04d}"
        
        print(f"[*] Accessing [{request_id}]: {url}")
        
        if self.engine == "spa":
            body_filename = f"req_{request_id}_body_rendered.html"
            trace_filename = f"req_{request_id}_trace.har"
            screenshot_filename = f"req_{request_id}_screenshot.png"
        else:
            body_filename = f"req_{request_id}_body.html"
            trace_filename = f"req_{request_id}_trace.txt"
            screenshot_filename = None

        body_path = os.path.join(self.case_paths["evidence"], body_filename)
        trace_path = os.path.join(self.case_paths["evidence"], trace_filename)
        screenshot_path = os.path.join(self.case_paths["evidence"], screenshot_filename) if screenshot_filename else None
        
        user_agent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"
        
        async with self.semaphore:
            if self.engine == "spa":
                await self.curl_client.capture(url, body_path, trace_path, user_agent, screenshot_path)
            else:
                await self.curl_client.capture(url, body_path, trace_path, user_agent)
        
        if os.path.exists(body_path):
            with open(body_path, "r", encoding="utf-8", errors="ignore") as f:
                html = f.read()
            
            page_data = HTMLParser.parse(url, html, parent, depth, self.root_domain)
            self.graph_manager.add_node(page_data)
            
            ForensicUtils.update_integrity_manifest(self.case_paths["evidence"])
            
            print(f"[+] Captured [{request_id}]: {url} | E:{len(page_data.emails)} N:{len(page_data.names)}")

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
        metadata = await ForensicUtils.get_curl_metadata()
        metadata["root_url"] = self.root_url
        ForensicUtils.save_metadata(self.case_paths["root"], metadata)
        
        await self.queue.put((self.root_url, None, 0))
        workers = [asyncio.create_task(self.worker()) for _ in range(5)]
        
        await self.queue.join()
        for w in workers: w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
            
        print(f"[*] Crawling finished. {len(self.visited)} URLs visited.")
        print(f"[*] Report: {self.case_paths['root']}")
