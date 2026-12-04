"""Optional pluggable Vision/LLM Verifier (Gemini API or local Ollama) for ambiguous Stage 2 screenshots."""

from __future__ import annotations

import base64
import json
import re
from pathlib import Path

import httpx

from patroli.config import Settings
from patroli.models import Category, VisionResult

VISION_PROMPT = """You are a defensive cybersecurity analyst classifying a website screenshot from Indonesia.
Determine whether this screenshot is an ACTIVE illegal online gambling site (judol: slot, togel, sabung ayam, sportsbook),
an ACTIVE phishing/scam page (impersonating an Indonesian bank/e-wallet/courier/government asking for PIN/OTP/credentials or APK download),
or a BENIGN / NEWS / PARKED page.

Respond ONLY in valid JSON with this exact schema:
{
  "is_illegal": true or false,
  "category": "JUDOL" | "SISIPAN_JUDOL" | "PHISHING_SCAM" | "APK_SCAM" | "BENIGN",
  "confidence": 0.0 to 1.0,
  "notes": "one concise sentence explaining visual evidence"
}
"""


class VisionVerifier:
    """Offline-first optional screenshot verifier. Disabled by default (vision_provider='none')."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    @property
    def enabled(self) -> bool:
        if self.settings.vision_provider == "gemini":
            return bool(self.settings.gemini_api_key)
        if self.settings.vision_provider == "ollama":
            return bool(self.settings.ollama_base_url)
        return False

    async def verify_screenshot(self, screenshot_path: Path, url: str) -> VisionResult | None:
        if not self.enabled or not screenshot_path.exists():
            return None

        raw_bytes = screenshot_path.read_bytes()
        mime = "image/webp" if screenshot_path.suffix.lower() == ".webp" else "image/png"
        b64 = base64.b64encode(raw_bytes).decode("ascii")

        if self.settings.vision_provider == "gemini":
            return await self._call_gemini(b64, mime, url)
        if self.settings.vision_provider == "ollama":
            return await self._call_ollama(b64, url)
        return None

    async def _call_gemini(self, b64_img: str, mime: str, url: str) -> VisionResult | None:
        api_key = self.settings.gemini_api_key
        if not api_key:
            return None
        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.settings.gemini_model}:generateContent"
        )
        payload = {
            "contents": [
                {
                    "parts": [
                        {"text": f"{VISION_PROMPT}\nTarget URL: {url}"},
                        {"inline_data": {"mime_type": mime, "data": b64_img}},
                    ]
                }
            ],
            "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
        }
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(endpoint, params={"key": api_key}, json=payload)
                resp.raise_for_status()
                data = resp.json()
                text = data["candidates"][0]["content"]["parts"][0]["text"]
                return self._parse_json_response("gemini", text)
        except Exception as exc:
            return VisionResult(provider="gemini", is_illegal=None, confidence=0.0, notes=f"error: {exc}")

    async def _call_ollama(self, b64_img: str, url: str) -> VisionResult | None:
        endpoint = f"{self.settings.ollama_base_url.rstrip('/')}/api/generate"
        payload = {
            "model": self.settings.ollama_model,
            "prompt": f"{VISION_PROMPT}\nTarget URL: {url}",
            "images": [b64_img],
            "format": "json",
            "stream": False,
        }
        try:
            async with httpx.AsyncClient(timeout=45.0) as client:
                resp = await client.post(endpoint, json=payload)
                resp.raise_for_status()
                data = resp.json()
                return self._parse_json_response("ollama", data.get("response", ""))
        except Exception as exc:
            return VisionResult(provider="ollama", is_illegal=None, confidence=0.0, notes=f"error: {exc}")

    @staticmethod
    def _parse_json_response(provider: str, text: str) -> VisionResult:
        m = re.search(r"\{.*\}", text, flags=re.DOTALL)
        if not m:
            return VisionResult(provider=provider, is_illegal=None, confidence=0.0, notes="invalid JSON response")
        parsed = json.loads(m.group(0))
        cat_raw = str(parsed.get("category", "BENIGN")).upper()
        cat_map = {
            "JUDOL": Category.JUDOL,
            "SISIPAN_JUDOL": Category.SISIPAN_JUDOL,
            "PHISHING_SCAM": Category.PHISHING_SCAM,
            "APK_SCAM": Category.APK_SCAM,
        }
        return VisionResult(
            provider=provider,
            is_illegal=bool(parsed.get("is_illegal")),
            category_hint=cat_map.get(cat_raw),
            confidence=float(parsed.get("confidence", 0.0)),
            notes=str(parsed.get("notes", ""))[:300],
        )
