"""Application configuration and guardrails for Patroli Crawler."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables (.env) and CLI overrides."""

    model_config = SettingsConfigDict(
        env_prefix="PATROLI_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Storage & Export
    data_dir: Path = Field(default=Path("data"))
    auto_csv_batch_size: int = Field(default=19, ge=1, le=10000)
    auto_zip_every_csv: int = Field(default=50, ge=0, le=10000)
    remove_csv_after_zip: bool = Field(default=False)

    # Distributed Multi-Worker Partitioning & Google Drive Sync (Anti-Duplicate Local vs Colab)
    worker_name: str = Field(default="local")
    partition_index: int = Field(default=0, ge=0, le=99)
    partition_total: int = Field(default=1, ge=1, le=100)
    drive_sync_dir: Path | None = Field(default=None)
    dedup_import_dir: Path | None = Field(default=None)

    # High-Throughput Concurrency & Guardrails (Safe Bounded Patrol)
    http_workers: int = Field(default=120, ge=1, le=500)
    browser_workers: int = Field(default=2, ge=1, le=8)
    per_host_rps: float = Field(default=1.0, gt=0.05, le=20.0)
    max_spider_depth: int = Field(default=2, ge=0, le=6)
    max_gov_internal_links: int = Field(default=15, ge=1, le=100)
    max_outbound_per_page: int = Field(default=25, ge=1, le=200)
    http_timeout_sec: float = Field(default=12.0, ge=2.0, le=60.0)
    browser_timeout_ms: int = Field(default=20000, ge=5000, le=60000)
    max_html_bytes: int = Field(default=750_000, ge=50_000, le=5_000_000)
    screenshot_quota_mb: int = Field(default=2048, ge=50, le=100_000)
    queue_max_size: int = Field(default=50_000, ge=500, le=500_000)

    # Discovery (Direct RFC 6962 + C2SP Static CT Tiled Log Poller)
    ct_enabled: bool = Field(default=True)
    ct_backfill_entries: int = Field(default=10_000, ge=0, le=2_000_000)
    ct_enable_backward_sweep: bool = Field(default=True)
    ct_sweep_queue_threshold: int = Field(default=400, ge=20, le=10_000)
    ct_poll_interval_sec: float = Field(default=2.0, ge=0.5, le=60.0)
    ct_batch_size: int = Field(default=256, ge=32, le=1024)
    ct_max_logs: int = Field(default=6, ge=1, le=12)
    ct_log_list_url: str = Field(
        default="https://www.gstatic.com/ct/log_list/v3/log_list.json"
    )

    # Dual-DNS & Optional Proxy
    doh_endpoint: str = Field(default="https://cloudflare-dns.com/dns-query")
    doh_fallback_endpoints: list[str] = Field(
        default_factory=lambda: [
            "https://dns.google/resolve",
            "https://dns.quad9.net:5053/dns-query",
        ]
    )
    proxy_url: str | None = Field(default=None)
    proxy_file: Path | None = Field(default=None)

    # Optional Vision/LLM Verifier for ambiguous Stage 2 screenshots (default: none)
    vision_provider: Literal["none", "gemini", "ollama"] = Field(default="none")
    gemini_api_key: str | None = Field(default=None)
    gemini_model: str = Field(default="gemini-2.5-flash")
    ollama_base_url: str = Field(default="http://127.0.0.1:11434")
    ollama_model: str = Field(default="llava")

    # Dashboard
    dashboard_host: str = Field(default="127.0.0.1")
    dashboard_port: int = Field(default=8765, ge=1024, le=65535)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "patroli.db"

    @property
    def exports_dir(self) -> Path:
        return self.data_dir / "exports"

    @property
    def zips_dir(self) -> Path:
        return self.data_dir / "exports" / "zips"

    @property
    def screenshots_dir(self) -> Path:
        return self.data_dir / "screenshots"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.zips_dir.mkdir(parents=True, exist_ok=True)
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)
        if self.drive_sync_dir is not None:
            (self.drive_sync_dir / "csv" / self.worker_name).mkdir(parents=True, exist_ok=True)
            (self.drive_sync_dir / "zips").mkdir(parents=True, exist_ok=True)
            (self.drive_sync_dir / "state").mkdir(parents=True, exist_ok=True)

    def load_proxies(self) -> list[str]:
        proxies: list[str] = []
        if self.proxy_url and self.proxy_url.strip():
            proxies.append(self.proxy_url.strip())
        if self.proxy_file and self.proxy_file.exists():
            for line in self.proxy_file.read_text(encoding="utf-8").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    proxies.append(stripped)
        return list(dict.fromkeys(proxies))
