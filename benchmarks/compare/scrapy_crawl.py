"""Minimal Scrapy crawl used only as a generic-crawler reference in the comparison.

Follows every link and attachment up to depth 2, with the same concurrency as the WKrawler benchmark,
stores each response body and writes the list of fetched URLs (HTTP 200) to ``urls.txt``.

Usage: python scrapy_crawl.py <root_url> <out_dir>
"""

import sys
from pathlib import Path
from urllib.parse import urlparse

import scrapy
from scrapy.crawler import CrawlerProcess
from scrapy.linkextractors import LinkExtractor


class Spider(scrapy.Spider):
    name = "reference"

    def __init__(self, root: str, out: str, **kwargs):
        super().__init__(**kwargs)
        self.start_urls = [root]
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.urls = open(self.out / "urls.txt", "w", encoding="utf-8")
        # Attachments (pdf, zip, images) are linked from <a>/<img>; deny_extensions=() keeps them.
        self.links = LinkExtractor(deny_extensions=[], tags=("a", "area", "img"), attrs=("href", "src"))

    def parse(self, response):
        self.urls.write(response.url + "\n")
        name = urlparse(response.url).path.strip("/").replace("/", "_") or "index"
        (self.out / name).write_bytes(response.body)
        if isinstance(response, scrapy.http.TextResponse):  # binary attachments have no links
            for link in self.links.extract_links(response):
                yield response.follow(link.url, callback=self.parse)

    def closed(self, reason):
        self.urls.close()


if __name__ == "__main__":
    process = CrawlerProcess(
        settings={
            "DEPTH_LIMIT": 2,
            "CONCURRENT_REQUESTS": 4,
            "ROBOTSTXT_OBEY": False,
            "LOG_LEVEL": "ERROR",
            "TELNETCONSOLE_ENABLED": False,
            "HTTPERROR_ALLOW_ALL": False,
        }
    )
    process.crawl(Spider, root=sys.argv[1], out=sys.argv[2])
    process.start()
