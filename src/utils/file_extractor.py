"""Forensic File and Attachment Extractor with ExifTool metadata parsing."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from typing import Any, ClassVar
from urllib.parse import unquote, urljoin, urlparse

from src.utils.proxy_manager import ProxyManager, proxy_manager as default_proxy_manager
from src.utils.security import SecurityUtils

logger = logging.getLogger(__name__)


def _dump_json_file(path: str, data: Any) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)


class FileExtractor:
    """Handles downloading evidence attachments and executing ExifTool extraction."""

    TARGET_EXTENSIONS: ClassVar[set[str]] = {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".tiff",
        ".webp",
        ".mp3",
        ".mp4",
        ".avi",
        ".mov",
        ".zip",
        ".tar",
        ".gz",
        ".7z",
    }

    @classmethod
    def extract_file_urls(cls, page_url: str, related_links: set[str]) -> set[str]:
        """Extract absolute URLs matching supported evidence attachment extensions."""
        file_urls: set[str] = set()
        for link in related_links:
            abs_link = urljoin(page_url, link)
            parsed = urlparse(abs_link)
            path = unquote(parsed.path).lower()
            ext = os.path.splitext(path)[1]
            if ext in cls.TARGET_EXTENSIONS:
                file_urls.add(abs_link)
        return file_urls

    @staticmethod
    async def extract_exiftool_metadata(file_path: str) -> dict[str, Any]:
        """Executa exiftool -j -g no arquivo para extrair grupos de metadados brutos."""
        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                "exiftool",
                "-j",
                "-g",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=30.0)
            if process.returncode == 0 and stdout:
                data = json.loads(stdout.decode("utf-8", errors="ignore"))
                if isinstance(data, list) and len(data) > 0:
                    return data[0]
            err_msg = stderr.decode("utf-8", errors="ignore") or "ExifTool execution failed"
            return {"error": err_msg}
        except TimeoutError:
            if process:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            logger.warning("ExifTool execution timed out for %s", file_path)
            return {"error": "ExifTool execution timed out after 30s"}
        except (OSError, FileNotFoundError) as err:
            logger.debug("ExifTool not available or accessible: %s", err)
            return {"error": f"ExifTool not available: {err}"}
        except Exception as err:
            logger.exception("Failed to execute ExifTool on %s: %s", file_path, err)
            return {"error": f"Failed to execute ExifTool: {err}"}

    @classmethod
    async def download_and_extract(
        cls,
        file_url: str,
        files_dir: str,
        request_id: str,
        proxy: str | None = None,
        user_agent: str | None = None,
        cookie_jar: str | None = None,
        proxy_mgr: ProxyManager | None = None,
    ) -> dict[str, Any]:
        """Baixa o anexo utilizando o binário cURL nativo com o proxy Tor/SOCKS5h do caso."""
        parsed_url = urlparse(file_url)
        raw_filename = os.path.basename(unquote(parsed_url.path)) or f"file_{request_id}.bin"
        safe_filename = re.sub(r"[^\w\.\-_]", "_", raw_filename)
        dest_filename = f"req_{request_id}_{safe_filename}"
        dest_path = os.path.join(files_dir, dest_filename)

        exif_json_filename = f"{dest_filename}.exif.json"
        exif_json_path = os.path.join(files_dir, exif_json_filename)

        ua = user_agent or SecurityUtils.get_random_user_agent()

        cmd = [
            "curl",
            "-sS",
            "-L",
            "-A",
            ua,
            "-o",
            dest_path,
            "--connect-timeout",
            "30",
            "--max-time",
            "120",
        ]

        active_proxy_mgr = proxy_mgr or default_proxy_manager
        formatted_proxy = active_proxy_mgr.format_proxy_for_curl(proxy, file_url)
        if formatted_proxy:
            cmd.extend(["--proxy", formatted_proxy])

        if cookie_jar and await asyncio.to_thread(os.path.exists, cookie_jar):
            cmd.extend(["-b", cookie_jar])

        cmd.append(file_url)

        process = None
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await asyncio.wait_for(process.communicate(), timeout=125.0)
            dest_exists = await asyncio.to_thread(os.path.exists, dest_path)
            if process.returncode != 0 or not dest_exists:
                return {
                    "url": file_url,
                    "status": "download_failed",
                    "error": stderr.decode("utf-8", errors="ignore"),
                }
        except TimeoutError:
            if process:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
            return {
                "url": file_url,
                "status": "download_failed",
                "error": "Download timed out after 120s",
            }
        except Exception as err:
            logger.exception("Download error for %s: %s", file_url, err)
            return {
                "url": file_url,
                "status": "error",
                "message": str(err),
            }

        # Extração dos metadados EXIF
        raw_exif_data = await cls.extract_exiftool_metadata(dest_path)

        try:
            await asyncio.to_thread(_dump_json_file, exif_json_path, raw_exif_data)
        except OSError as err:
            logger.error("Erro ao salvar JSON EXIF para %s: %s", dest_filename, err)
            print(f"[!] Erro ao salvar JSON EXIF para {dest_filename}: {err}")

        return {
            "url": file_url,
            "filename": dest_filename,
            "file_path": dest_path,
            "exif_json_path": exif_json_path,
            "exif_metadata": raw_exif_data,
        }
