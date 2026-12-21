"""Клиент SeMa для создания сессий (ТЗ v1.17, п. 4)."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Dict, List, Optional
from urllib import error, request
from urllib.parse import urlencode

from .metrics import Metrics

log = logging.getLogger(__name__)

def mask(value) -> str:
    masked = str(value)
    if not masked:
        return "";
    return masked[:1]+"***"+masked[-1]

class SeMaException(Exception):
    """SeMa недоступна или вернула ошибку."""


class SemaClient:
    def __init__(self, create_url: str, api_key: str, timeout: float,
                 metrics: Optional[Metrics] = None, method="POST"):
        log.debug("SemaClient.__init__: create_url:%r, api_key:%r, timeout:%r, metrics:%r",
            create_url, mask(api_key), timeout, metrics)
        self.create_url = create_url
        self.api_key = api_key
        self.timeout = float(timeout)
        self._metrics = metrics
        self.method = method

    def _create_sync(self, subject: str, groups: Optional[List[str]]) -> tuple[bytes, str]:
        log.debug("SemaClient._create_sync: subject:%r, groups:%r",
            subject, groups)
        body: Dict[str, Any] = {"subject": subject, "meta": {}}
        if groups is not None:
            body["meta"]["groups"] = groups
        if self.method == "GET":
            body["meta"] = json.dumps(body["meta"], ensure_ascii=False)
            query_string = urlencode(body)
            url = f"{self.create_url}?{query_string}"
            log.debug("method=%r, url=%r", self.method, url)

            req = request.Request(
                url,
                method="GET",
                headers={
                    "X-Api-Key": self.api_key,
                    # Для GET с query-параметрами Content-Type обычно не нужен
                },
            )

        else: #  method == "POST"
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            log.debug("method=%r, url=%r, data=%r", self.method, self.create_url, data)
            req = request.Request(
                self.create_url,
                data=data,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "X-Api-Key": self.api_key,
                },
            )
        
        t0 = time.monotonic()
        try:
            with request.urlopen(req, timeout=self.timeout) as resp:
                raw_response = resp.read() # читаем байты
                status = getattr(resp, "status", resp.getcode())
        except (error.URLError, error.HTTPError, TimeoutError, ValueError, OSError) as exc:
            self._observe("author_sema_create_seconds", time.monotonic() - t0)
            if self._metrics:
                self._metrics.inc("author_sema_create_total", {"result": "fail"})
            raise SeMaException(f"{type(exc).__name__}: {str(exc)}") from exc
        self._observe("author_sema_create_seconds", time.monotonic() - t0)

        log.debug("status=%r, raw_response=%r",status,raw_response)

        if status < 200 or status >= 300:
            if self._metrics:
                self._metrics.inc("author_sema_create_total", {"result": "fail"})
            raise SeMaException(f"Unexpected HTTP status: {status}")

        if self._metrics:
            self._metrics.inc("author_sema_create_total", {"result": "ok"})
        return (raw_response, resp.headers.get('Content-Type', 'application/octet-stream'))

    def _observe(self, name: str, seconds: float) -> None:
        if self._metrics is not None:
            self._metrics.observe(name, seconds)

    async def create(self, subject: str, groups: Optional[List[str]] = None) -> tuple[bytes, str]:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._create_sync, subject, groups)
