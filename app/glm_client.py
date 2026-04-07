from __future__ import annotations

import json
from typing import Any

import httpx

from app.config import settings


class GLMClient:
    def __init__(self) -> None:
        self.enabled = bool(settings.zai_api_key)

    async def chat_json(
        self,
        system_prompt: str,
        user_prompt: str,
        fallback: dict[str, Any],
        temperature: float = 0.2,
    ) -> dict[str, Any]:
        if not self.enabled:
            return fallback

        url = f"{settings.zai_base_url}/chat/completions"
        payload = {
            "model": settings.zai_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": temperature,
            "response_format": {"type": "json_object"},
        }
        headers = {
            "Authorization": f"Bearer {settings.zai_api_key}",
            "Content-Type": "application/json",
        }

        try:
            async with httpx.AsyncClient(timeout=40.0) as client:
                resp = await client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                content = data["choices"][0]["message"]["content"]
                if isinstance(content, dict):
                    return content
                return json.loads(content)
        except Exception:
            return fallback


glm_client = GLMClient()
