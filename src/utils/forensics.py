import asyncio
import hashlib
import json
import os
import platform
from datetime import datetime
from pathlib import Path
from typing import Dict, Any

class ForensicUtils:
    @staticmethod
    async def get_curl_metadata() -> Dict[str, Any]:
        try:
            process = await asyncio.create_subprocess_exec(
                "curl", "--version",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await process.communicate()
            version_info = stdout.decode().strip()
            
            return {
                "tool": "curl",
                "version_raw": version_info,
                "platform": platform.platform(),
                "python_version": platform.python_version(),
                "timestamp_utc": datetime.utcnow().isoformat() + "Z"
            }
        except Exception as e:
            return {"error": f"Failed to capture curl metadata: {str(e)}"}

    @staticmethod
    def calculate_sha256(file_path: str) -> str:
        sha256_hash = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
        except FileNotFoundError:
            return "FILE_NOT_FOUND"

    @staticmethod
    def create_case_structure(base_dir: str, domain: str) -> Dict[str, str]:
        timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        case_name = f"{domain.replace(".", "_")}_{timestamp}"
        case_path = Path(base_dir) / case_name
        
        paths = {
            "root": str(case_path),
            "evidence": str(case_path / "evidence"),
            "cookies": str(case_path / "cookies"),
            "logs": str(case_path / "logs")
        }
        
        for p in paths.values():
            os.makedirs(p, exist_ok=True)
            
        return paths

    @staticmethod
    def save_metadata(case_path: str, metadata: Dict[str, Any]):
        with open(os.path.join(case_path, "metadata.json"), "w") as f:
            json.dump(metadata, f, indent=4)

    @staticmethod
    def update_integrity_manifest(evidence_dir: str):
        manifest_path = os.path.join(evidence_dir, "integrity.sha256")
        hashes = []
        
        if not os.path.exists(evidence_dir):
            return

        for filename in sorted(os.listdir(evidence_dir)):
            if filename == "integrity.sha256":
                continue
            file_path = os.path.join(evidence_dir, filename)
            if os.path.isfile(file_path):
                file_hash = ForensicUtils.calculate_sha256(file_path)
                hashes.append(f"{file_hash}  {filename}")
        
        with open(manifest_path, "w") as f:
            f.write("\n".join(hashes))
