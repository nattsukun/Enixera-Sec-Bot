"""Real-time live OS & Security Telemetry sampler for Enixera-Sec-Bot SOC Console.

Samples CPU %, RAM %, Disk %, Network throughput, TCP listening/established
connections, uptime, and top processes via psutil every ~2s into a rolling
60-point ring buffer for live SVG sparklines and SSE broadcast.
"""

from __future__ import annotations

import collections
import os
import socket
import threading
import time
from datetime import datetime, timezone
from typing import Any

try:
    import psutil
except ImportError:  # pragma: no cover
    psutil = None  # type: ignore


class RealTimeTelemetryCollector:
    """Thread-safe live system & network telemetry collector with 60-sample history."""

    def __init__(self, interval: float = 2.0, max_points: int = 60) -> None:
        self.interval = max(1.0, interval)
        self._history: collections.deque[dict[str, Any]] = collections.deque(maxlen=max_points)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._callbacks: list[Any] = []
        self._prev_net = psutil.net_io_counters() if psutil is not None else None
        self._prev_ts = time.time()
        if psutil is not None:
            try:
                psutil.cpu_percent(interval=None)  # Prime non-blocking CPU delta
            except Exception:
                pass

    def add_callback(self, fn: Any) -> None:
        with self._lock:
            self._callbacks.append(fn)

    def sample_once(self) -> dict[str, Any]:
        now = time.time()
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        ts_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if psutil is None:
            point = {
                "ts": ts,
                "timestamp_utc": ts_iso,
                "hostname": socket.gethostname(),
                "psutil_available": False,
                "cpu_pct": 0.0,
                "ram_pct": 0.0,
                "ram_used_gb": 0.0,
                "ram_total_gb": 0.0,
                "disk_pct": 0.0,
                "disk_free_gb": 0.0,
                "net_rx_kbps": 0.0,
                "net_tx_kbps": 0.0,
                "tcp_listening": 0,
                "tcp_established": 0,
                "process_count": 0,
                "uptime_hours": 0.0,
                "top_processes": [],
            }
        else:
            cpu_pct = round(float(psutil.cpu_percent(interval=None)), 1)
            vm = psutil.virtual_memory()
            disk_root = "C:\\" if os.name == "nt" else "/"
            du = psutil.disk_usage(disk_root)

            net_now = psutil.net_io_counters()
            dt = max(0.2, now - self._prev_ts)
            rx_kbps = 0.0
            tx_kbps = 0.0
            if self._prev_net is not None and net_now is not None:
                rx_kbps = round(max(0.0, (net_now.bytes_recv - self._prev_net.bytes_recv) / dt / 1024.0), 1)
                tx_kbps = round(max(0.0, (net_now.bytes_sent - self._prev_net.bytes_sent) / dt / 1024.0), 1)
            self._prev_net = net_now
            self._prev_ts = now

            listening = 0
            established = 0
            try:
                for c in psutil.net_connections(kind="tcp"):
                    if c.status == "LISTEN":
                        listening += 1
                    elif c.status == "ESTABLISHED":
                        established += 1
            except Exception:
                pass

            top_procs: list[dict[str, Any]] = []
            try:
                procs = []
                for p in psutil.process_iter(["pid", "name", "memory_percent"]):
                    info = p.info
                    if info and info.get("name"):
                        procs.append(
                            {
                                "pid": info["pid"],
                                "name": str(info["name"])[:28],
                                "mem_pct": round(float(info.get("memory_percent") or 0.0), 2),
                            }
                        )
                top_procs = sorted(procs, key=lambda x: -x["mem_pct"])[:5]
                proc_count = len(procs)
            except Exception:
                proc_count = 0

            uptime_h = round(max(0.0, (now - psutil.boot_time()) / 3600.0), 1)
            point = {
                "ts": ts,
                "timestamp_utc": ts_iso,
                "hostname": socket.gethostname(),
                "psutil_available": True,
                "cpu_pct": cpu_pct,
                "ram_pct": round(float(vm.percent), 1),
                "ram_used_gb": round(vm.used / (1024**3), 2),
                "ram_total_gb": round(vm.total / (1024**3), 2),
                "disk_pct": round(float(du.percent), 1),
                "disk_free_gb": round(du.free / (1024**3), 2),
                "net_rx_kbps": rx_kbps,
                "net_tx_kbps": tx_kbps,
                "tcp_listening": listening,
                "tcp_established": established,
                "process_count": proc_count,
                "uptime_hours": uptime_h,
                "top_processes": top_procs,
            }

        with self._lock:
            self._history.append(point)
            cbs = list(self._callbacks)
        for cb in cbs:
            try:
                cb(point)
            except Exception:
                pass
        return point

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self.sample_once()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self._stop_event.wait(self.interval)
                if not self._stop_event.is_set():
                    self.sample_once()

        self._thread = threading.Thread(target=_loop, name="enixera_sec_bot-telemetry", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def latest(self) -> dict[str, Any]:
        with self._lock:
            if self._history:
                return dict(self._history[-1])
        return self.sample_once()

    def history(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history)
