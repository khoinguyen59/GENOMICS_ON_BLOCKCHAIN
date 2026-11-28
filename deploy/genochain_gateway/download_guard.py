"""GenoChain gateway — Global download concurrency guard, slow-read floor, and half-close socket reaper."""
import selectors
import socket
import threading
import time
from ._common import (
    DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC,
    DEFAULT_SLOW_READ_GRACE_SEC,
    POST_ECRECOVER_HALF_CLOSE_GRACE_SEC,
    UNAUTH_KERNEL_DRAIN_MAX_BYTES,
)
from .netutil import normalize_rate_limit_ip_key


def compute_default_global_download_cap(max_workers: int) -> int:
    """Reserve dedicated worker headroom for /healthz, /metrics, and fast auth checks (GW-01)."""
    workers = max(1, int(max_workers))
    if workers <= 2:
        return 1
    reserved = max(2, min(16, workers // 4))
    return max(1, workers - reserved)


class DownloadStreamGuard:
    """
    Thread-safe per-IP (/32 IPv4, /64 IPv6) and global concurrent download stream limiter
    plus sustained minimum read-rate enforcement so slow-read floods can NEVER starve /healthz (GW-01).
    """

    def __init__(
        self,
        *,
        max_per_ip: int,
        max_workers: int,
        max_global: int | None = None,
        min_bytes_per_sec: int = DEFAULT_MIN_DOWNLOAD_BYTES_PER_SEC,
        slow_read_grace_sec: float = DEFAULT_SLOW_READ_GRACE_SEC,
    ):
        self._max_per_ip = max(1, int(max_per_ip))
        self._max_global = (
            max(1, int(max_global))
            if (max_global is not None and int(max_global) > 0)
            else compute_default_global_download_cap(max_workers)
        )
        self._min_bytes_per_sec = max(0, int(min_bytes_per_sec))
        self._slow_read_grace_sec = max(0.2, float(slow_read_grace_sec))
        self._lock = threading.Lock()
        self._active_global = 0
        self._active_by_ip: dict[str, int] = {}

    @property
    def max_global(self) -> int:
        return self._max_global

    @property
    def min_bytes_per_sec(self) -> int:
        return self._min_bytes_per_sec

    @property
    def slow_read_grace_sec(self) -> float:
        return self._slow_read_grace_sec

    def try_acquire(self, client_ip: str) -> tuple[bool, str, str]:
        ip_key = normalize_rate_limit_ip_key(client_ip)
        with self._lock:
            cur_ip = self._active_by_ip.get(ip_key, 0)
            if cur_ip >= self._max_per_ip:
                return False, ip_key, "Too many concurrent downloads from this IP; retry shortly."
            if self._active_global >= self._max_global:
                return False, ip_key, "Global concurrent download limit reached; retry shortly."
            self._active_by_ip[ip_key] = cur_ip + 1
            self._active_global += 1
            return True, ip_key, "ok"

    def release(self, ip_key: str) -> None:
        with self._lock:
            self._active_global = max(0, self._active_global - 1)
            rem = self._active_by_ip.get(ip_key, 1) - 1
            if rem <= 0:
                self._active_by_ip.pop(ip_key, None)
            else:
                self._active_by_ip[ip_key] = rem

    def check_sustained_rate(self, total_written: int, started_mono: float, now_mono: float | None = None) -> bool:
        if self._min_bytes_per_sec <= 0:
            return True
        now = time.monotonic() if now_mono is None else float(now_mono)
        elapsed = now - started_mono
        if elapsed < self._slow_read_grace_sec:
            return True
        return (float(total_written) / max(0.001, elapsed)) >= float(self._min_bytes_per_sec)


class _HalfCloseSocketReaper:
    """
    Bounded non-blocking RFC 9112 §9.6 half-close socket reaper (Nginx lingering_close pattern).
    """

    def __init__(
        self,
        *,
        max_sockets: int = 128,
        linger_sec: float = POST_ECRECOVER_HALF_CLOSE_GRACE_SEC,
        max_drain_bytes: int = UNAUTH_KERNEL_DRAIN_MAX_BYTES,
    ):
        self._max_sockets = max(8, int(max_sockets))
        self._linger_sec = max(0.01, float(linger_sec))
        self._max_drain_bytes = max(4096, int(max_drain_bytes))
        self._lock = threading.Lock()
        self._sockets: dict[socket.socket, list] = {}
        self._pending_add: list[tuple[socket.socket, float, int]] = []
        self._wakeup = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def hand_off(self, sock: socket.socket) -> bool:
        if sock is None:
            return False
        try:
            if sock.fileno() < 0:
                return False
        except OSError:
            return False
        with self._lock:
            if self._stop.is_set() or (len(self._sockets) + len(self._pending_add)) >= self._max_sockets:
                return False
            try:
                sock.setblocking(False)
            except OSError:
                return False
            self._pending_add.append((sock, time.monotonic() + self._linger_sec, self._max_drain_bytes))
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run,
                    name="GatewayHalfCloseReaper",
                    daemon=True,
                )
                self._thread.start()
            self._wakeup.set()
            return True

    @staticmethod
    def _safe_close(sock: socket.socket) -> None:
        try:
            sock.close()
        except OSError:
            pass

    @staticmethod
    def _safe_unregister(sel: selectors.BaseSelector, sock: socket.socket) -> None:
        try:
            sel.unregister(sock)
        except (KeyError, ValueError, OSError):
            pass

    def _run(self) -> None:
        sel = selectors.DefaultSelector()
        try:
            while not self._stop.is_set():
                now = time.monotonic()
                to_close: list[socket.socket] = []
                new_batch: list[tuple[socket.socket, float, int]] = []
                with self._lock:
                    if self._pending_add:
                        new_batch = self._pending_add
                        self._pending_add = []
                for s, dl, rem in new_batch:
                    try:
                        if s.fileno() < 0:
                            to_close.append(s)
                            continue
                        sel.register(s, selectors.EVENT_READ)
                        with self._lock:
                            self._sockets[s] = [dl, rem]
                    except (OSError, ValueError, KeyError):
                        to_close.append(s)

                earliest_dl = now + 0.05
                active_count = 0
                with self._lock:
                    for s, state in list(self._sockets.items()):
                        dl = state[0]
                        try:
                            fd_ok = s.fileno() >= 0
                        except OSError:
                            fd_ok = False
                        if (not fd_ok) or now >= dl or state[1] <= 0:
                            self._sockets.pop(s, None)
                            to_close.append(s)
                        else:
                            active_count += 1
                            if dl < earliest_dl:
                                earliest_dl = dl

                for s in to_close:
                    self._safe_unregister(sel, s)
                    self._safe_close(s)

                if active_count == 0:
                    self._wakeup.wait(timeout=0.1)
                    self._wakeup.clear()
                    continue

                wait_s = min(0.01, max(0.001, earliest_dl - time.monotonic()))
                try:
                    events = sel.select(timeout=wait_s)
                except (OSError, ValueError):
                    prune: list[socket.socket] = []
                    with self._lock:
                        for s in list(self._sockets.keys()):
                            try:
                                if s.fileno() < 0:
                                    self._sockets.pop(s, None)
                                    prune.append(s)
                            except OSError:
                                self._sockets.pop(s, None)
                                prune.append(s)
                        if not prune:
                            prune = list(self._sockets.keys())
                            self._sockets.clear()
                    for s in prune:
                        self._safe_unregister(sel, s)
                        self._safe_close(s)
                    continue

                close_now: list[socket.socket] = []
                for key, _mask in events:
                    s = key.fileobj
                    with self._lock:
                        st = self._sockets.get(s)
                        if st is None:
                            self._safe_unregister(sel, s)
                            continue
                        rem = int(st[1])
                    done = False
                    try:
                        chunk = s.recv(min(4096, max(1, rem)))
                        if not chunk:
                            done = True
                        else:
                            rem -= len(chunk)
                            if rem <= 0:
                                done = True
                    except BlockingIOError:
                        pass
                    except OSError:
                        done = True
                    with self._lock:
                        if done:
                            self._sockets.pop(s, None)
                            close_now.append(s)
                        elif s in self._sockets:
                            self._sockets[s][1] = rem
                for s in close_now:
                    self._safe_unregister(sel, s)
                    self._safe_close(s)
        finally:
            with self._lock:
                remaining = list(self._sockets.keys()) + [item[0] for item in self._pending_add]
                self._sockets.clear()
                self._pending_add.clear()
            for s in remaining:
                self._safe_unregister(sel, s)
                self._safe_close(s)
            try:
                sel.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        self._wakeup.set()
        t = self._thread
        if t is not None and t.is_alive():
            try:
                t.join(timeout=1.0)
            except Exception:
                pass
        with self._lock:
            remaining = list(self._sockets.keys()) + [item[0] for item in self._pending_add]
            self._sockets.clear()
            self._pending_add.clear()
        for s in remaining:
            self._safe_close(s)
