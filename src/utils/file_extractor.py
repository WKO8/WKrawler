import asyncio
import json
import os
import re
from typing import Any, Dict, Optional, Set
from urllib.parse import unquote, urljoin, urlparse

from src.utils.proxy_manager import proxy_manager
from src.utils.security import SecurityUtils


class FileExtractor:
    TARGET_EXTENSIONS = {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tiff", ".webp",
        ".mp3", ".mp4", ".avi", ".mov", ".zip", ".tar", ".gz", ".7z"
    }

    @staticmethod
    def extract_file_urls(page_url: str, related_links: Set[str]) -> Set[str]:
        file_urls = set()
        for link in related_links:
            abs_link = urljoin(page_url, link)
            parsed = urlparse(abs_link)
            path = unquote(parsed.path).lower()
            ext = os.path.splitext(path)[1]
            if ext in FileExtractor.TARGET_EXTENSIONS:
                file_urls.add(abs_link)
        return file_urls

    @staticmethod
    async def extract_exiftool_metadata(file_path: str) -> Dict[str, Any]:
        """
        Executa exiftool -j -g no arquivo para extrair 100% dos grupos de metadados
        brutos para auditoria pericial.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                "exiftool",
                "-j",
                "-g",
                file_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()
            if process.returncode == 0 and stdout:
                data = json.loads(stdout.decode("utf-8", errors="ignore"))
                if isinstance(data, list) and len(data) > 0:
                    return data[0]
            return {"error": stderr.decode("utf-8", errors="ignore") or "ExifTool execution failed"}
        except Exception as e:
            return {"error": f"Failed to execute ExifTool: {str(e)}"}

    @staticmethod
    async def download_and_extract(
        file_url: str,
        files_dir: str,
        request_id: str,
        proxy: Optional[str] = None,
        user_agent: Optional[str] = None,
        cookie_jar: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Baixa o anexo utilizando o binário cURL nativo com o proxy Tor/SOCKS5h do caso,
        eliminando vazamento de IP real e garantindo rigor pericial.
        """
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
            "-A", ua,
            "-o", dest_path,
            "--max-time", "120"
        ]

        formatted_proxy = proxy_manager.format_proxy_for_curl(proxy, file_url)
        if formatted_proxy:
            cmd.extend(["--proxy", formatted_proxy])

        if cookie_jar and os.path.exists(cookie_jar):
            cmd.extend(["-b", cookie_jar])

        cmd.append(file_url)

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await process.communicate()
            if process.returncode != 0 or not os.path.exists(dest_path):
                return {
                    "url": file_url,
                    "status": "download_failed",
                    "error": stderr.decode("utf-8", errors="ignore")
                }
        except Exception as e:
            return {
                "url": file_url,
                "status": "error",
                "message": str(e)
            }

        # Extração dos metadados EXIF
        raw_exif_data = await FileExtractor.extract_exiftool_metadata(dest_path)

        try:
            with open(exif_json_path, "w", encoding="utf-8") as f:
                json.dump(raw_exif_data, f, indent=4, ensure_ascii=False)
        except Exception as e:
            print(f"[!] Erro ao salvar JSON EXIF para {dest_filename}: {e}")

        return {
            "url": file_url,
            "filename": dest_filename,
            "file_path": dest_path,
            "exif_json_path": exif_json_path,
            "exif_metadata": raw_exif_data
        }

