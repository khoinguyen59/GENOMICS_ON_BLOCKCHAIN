"""GenoChain gateway — Client IP / trusted-proxy resolution, sliding-window rate limiting, deadline-bounded body readers.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import os
import time
import socket
import ipaddress
import threading
from collections import OrderedDict, deque
from ._common import CHUNK_HEX_RE, SAFE_FILENAME_RE, STREAM_CHUNK_BYTES


def sanitize_upload_filename(raw_name: str | None) -> str:
    """Sanitize optional upload filename header into a safe single basename."""
    base = os.path.basename(str(raw_name or "").strip()).replace("\r", "").replace("\n", "")
    if base and SAFE_FILENAME_RE.match(base) and base not in (".", ".."):
        return base
    return "payload.enc"


def prepare_upload_spool_dir(state_db_path: str | None) -> str | None:
    """
    Create and sanitize a disk-backed upload spool directory alongside --state-db so large
    uploads (up to 525 MiB GNC2-framed / 500 MiB plaintext) never spill into RAM-backed /tmp tmpfs and trigger container OOM kills.
    Returns None for :memory: test instances.
    """
    target = str(state_db_path or "").strip()
    if not target or target == ":memory:":
        return None
    parent = os.path.dirname(os.path.abspath(target))
    if not parent:
        return None
    spool_dir = os.path.join(parent, "spool")
    os.makedirs(spool_dir, mode=0o700, exist_ok=True)
    try:
        for entry in os.scandir(spool_dir):
            if entry.is_file(follow_symlinks=False):
                try:
                    os.unlink(entry.path)
                except OSError:
                    pass
    except OSError:
        pass
    return spool_dir


def parse_trusted_proxy_cidrs(
    raw: str | list[str] | tuple[str, ...] | None,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse comma-separated CIDRs or single IPs for trusted reverse proxies."""
    if not raw:
        return []
    tokens = raw.split(",") if isinstance(raw, str) else list(raw)
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for tok in tokens:
        clean = str(tok or "").strip()
        if not clean:
            continue
        nets.append(ipaddress.ip_network(clean, strict=False))
    return nets


def _parse_ip_address(raw: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = str(raw or "").strip()
    if not text:
        return None
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket > 1:
            text = text[1:end_bracket]
    elif text.count(":") == 1 and "." in text:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            text = host_part
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _ip_in_networks(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if addr is None or not networks:
        return False
    for net in networks:
        if addr.version == net.version and addr in net:
            return True
    return False


def resolve_client_ip(
    peer_ip: str,
    headers,
    trusted_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> str:
    """
    Resolve effective client IP.
    ONLY honors X-Forwarded-For (rightmost untrusted hop) or X-Real-IP when peer_ip
    lies within configured trusted_networks; otherwise ignores all proxy headers.
    """
    peer_addr = _parse_ip_address(peer_ip)
    normalized_peer = str(peer_addr) if peer_addr is not None else str(peer_ip or "unknown").strip() or "unknown"
    if not trusted_networks or not _ip_in_networks(peer_addr, trusted_networks):
        return normalized_peer

    # 1. Rightmost untrusted hop of X-Forwarded-For (immune to left-side client spoofing
    #    and immune to pass-through X-Real-IP spoofing when proxy only appends XFF).
    xff_values = headers.get_all("X-Forwarded-For") if hasattr(headers, "get_all") else None
    if xff_values is None:
        single_xff = headers.get("X-Forwarded-For") if headers is not None else None
        xff_values = [single_xff] if single_xff else []
    xff_hops: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for header_val in xff_values:
        for tok in str(header_val or "").split(","):
            parsed = _parse_ip_address(tok)
            if parsed is not None:
                xff_hops.append(parsed)
    if xff_hops:
        for hop in reversed(xff_hops):
            if not _ip_in_networks(hop, trusted_networks):
                return str(hop)

    # 2. Fallback to X-Real-IP when X-Forwarded-For is absent or contains only trusted proxy hops
    raw_real_ip = headers.get("X-Real-IP", "") if headers is not None else ""
    parsed_real = _parse_ip_address(raw_real_ip)
    if parsed_real is not None:
        return str(parsed_real)
    if xff_hops:
        return str(xff_hops[0])
    return normalized_peer


def normalize_rate_limit_ip_key(raw_ip: str | None) -> str:
    """
    GW-04: Normalize IPv6 client addresses to their canonical /64 prefix so an attacker rotating
    2^64 interface identifiers within one /64 allocation shares a single rate-limit & quota bucket.
    IPv4 addresses and non-IP keys (e.g. 0x... wallet addresses) remain unchanged.
    """
    text = str(raw_ip or "").strip()
    if not text or text.startswith("0x") or text.startswith("0X"):
        return text or "unknown"
    addr = _parse_ip_address(text)
    if addr is None:
        return text
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.is_loopback:
            return "::1"
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def normalize_subnet_quota_key(raw_ip: str | None) -> str:
    """
    GW-02: Normalize client IPs into IPv4 /24 or IPv6 /64 subnet buckets for NonceStore anti-saturation
    quotas so multi-EOA Sybil floods from a single IP/subnet cannot starve clean IPs.
    Loopback addresses return '' unless explicitly overridden so single-host test harnesses stay isolated.
    """
    text = str(raw_ip or "").strip()
    if not text:
        return ""
    addr = _parse_ip_address(text)
    if addr is None:
        return ""
    if addr.is_loopback:
        return f"loopback:{addr}"
    if isinstance(addr, ipaddress.IPv6Address):
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(ipaddress.IPv4Network((addr, 24), strict=False))


class SlidingWindowRateLimiter:
    """
    Thread-safe bounded sliding-window rate limiter with O(1) LRU eviction of oldest idle keys
    to guarantee bounded memory under arbitrary IP / key churn.
    """

    def __init__(
        self,
        max_requests: int,
        window_sec: float = 60.0,
        *,
        max_keys: int = 10_000,
        now_fn=None,
    ):
        self._max_requests = max(0, int(max_requests))
        self._window_sec = max(0.1, float(window_sec))
        self._max_keys = max(16, int(max_keys))
        self._now_fn = now_fn or time.monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def _evict_if_full_locked(self, cutoff: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        # First drop up to 32 expired oldest entries before evicting an active LRU key.
        expired_keys: list[str] = []
        for idx, (k, dq) in enumerate(self._buckets.items()):
            if idx >= 32:
                break
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                expired_keys.append(k)
        for k in expired_keys:
            self._buckets.pop(k, None)
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)

    def is_exceeded(self, key: str) -> bool:
        """Check whether key has already reached its window ceiling without recording a hit."""
        if self._max_requests <= 0:
            return False
        now = float(self._now_fn())
        cutoff = now - self._window_sec
        k = normalize_rate_limit_ip_key(key)
        with self._lock:
            dq = self._buckets.get(k)
            if dq is None:
                return False
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                self._buckets.pop(k, None)
                return False
            return len(dq) >= self._max_requests

    def record(self, key: str) -> int:
        """Record a hit for key and return the current sliding-window count."""
        if self._max_requests <= 0:
            return 0
        now = float(self._now_fn())
        cutoff = now - self._window_sec
        k = normalize_rate_limit_ip_key(key)
        with self._lock:
            dq = self._buckets.get(k)
            if dq is None:
                self._evict_if_full_locked(cutoff)
                dq = deque()
                self._buckets[k] = dq
            else:
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                self._buckets.move_to_end(k)
            dq.append(now)
            return len(dq)

    def allow(self, key: str) -> bool:
        """Atomically check and consume 1 request slot for key. Returns False if rate-limited."""
        if self._max_requests <= 0:
            return True
        now = float(self._now_fn())
        cutoff = now - self._window_sec
        k = normalize_rate_limit_ip_key(key)
        with self._lock:
            dq = self._buckets.get(k)
            if dq is None:
                self._evict_if_full_locked(cutoff)
                dq = deque()
                self._buckets[k] = dq
            else:
                while dq and dq[0] <= cutoff:
                    dq.popleft()
                self._buckets.move_to_end(k)
            if len(dq) >= self._max_requests:
                return False
            dq.append(now)
            return True


class _DeadlineRFile:
    """
    Per-recv monotonic wall-clock deadline wrapper around handler.rfile.
    Uses single-recv read1() + an internal bytearray buffer so C-level BufferedReader.readline()
    and BufferedReader.read() loops can NEVER bypass header/body deadlines via slow 1-byte drips,
    and partial upload bytes are returned immediately for H-08 bytes_spooled accounting.
    """

    def __init__(self, rfile, sock, deadline_mono: float | None = None, max_idle_sec: float | None = None):
        self._rfile = rfile
        self._sock = sock
        self._deadline: float | None = float(deadline_mono) if deadline_mono is not None else None
        self._max_idle_sec: float | None = float(max_idle_sec) if max_idle_sec is not None else None
        self._buf = bytearray()
        self._eof = False
        self.bytes_read = 0

    def set_deadline(self, deadline_mono: float | None, max_idle_sec: float | None = None) -> None:
        self._deadline = float(deadline_mono) if deadline_mono is not None else None
        self._max_idle_sec = float(max_idle_sec) if max_idle_sec is not None else None

    def drain_buffered(self, max_bytes: int) -> int:
        if max_bytes <= 0 or not self._buf:
            return 0
        take = min(len(self._buf), int(max_bytes))
        del self._buf[:take]
        return take

    def _apply_timeout(self) -> None:
        if self._deadline is None and self._max_idle_sec is None:
            return
        cap_sec = self._max_idle_sec if self._max_idle_sec is not None else 30.0
        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0.0:
                raise TimeoutError("HTTP read deadline exceeded.")
            eff_timeout = min(cap_sec, max(0.02, remaining))
        else:
            eff_timeout = max(0.02, cap_sec)
        if self._sock is not None and hasattr(self._sock, "settimeout"):
            try:
                self._sock.settimeout(eff_timeout)
            except OSError:
                pass

    def _fill_once(self, max_bytes: int = STREAM_CHUNK_BYTES) -> bytes:
        if self._eof:
            return b""
        self._apply_timeout()
        read1_fn = getattr(self._rfile, "read1", self._rfile.read)
        chunk = read1_fn(max(1, int(max_bytes)))
        if not chunk:
            self._eof = True
            return b""
        self.bytes_read += len(chunk)
        return chunk

    def readline(self, limit: int = -1) -> bytes:
        has_limit = limit is not None and int(limit) >= 0
        lim = int(limit) if has_limit else -1
        if has_limit and lim == 0:
            return b""
        while True:
            search_end = min(len(self._buf), lim) if has_limit else len(self._buf)
            nl = self._buf.find(b"\n", 0, search_end)
            if nl != -1:
                out = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                return out
            if has_limit and len(self._buf) >= lim:
                out = bytes(self._buf[:lim])
                del self._buf[:lim]
                return out
            if self._deadline is not None and time.monotonic() > self._deadline:
                raise TimeoutError("HTTP read deadline exceeded.")
            want = min(4096, lim - len(self._buf)) if has_limit else 4096
            chunk = self._fill_once(want)
            if not chunk:
                out = bytes(self._buf)
                self._buf.clear()
                return out
            self._buf.extend(chunk)
            if self._deadline is not None and time.monotonic() > self._deadline:
                # Even if a byte just arrived, fail immediately if the monotonic wall-clock deadline expired
                # before the line completed (blocks 1-byte/tick single-header Slowloris).
                check_end = min(len(self._buf), lim) if has_limit else len(self._buf)
                if self._buf.find(b"\n", 0, check_end) == -1 and (not has_limit or len(self._buf) < lim):
                    raise TimeoutError("HTTP read deadline exceeded.")

    def read1(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if self._buf:
            if size is None or size < 0 or size >= len(self._buf):
                out = bytes(self._buf)
                self._buf.clear()
                return out
            out = bytes(self._buf[:size])
            del self._buf[:size]
            return out
        want = STREAM_CHUNK_BYTES if size is None or size < 0 else min(STREAM_CHUNK_BYTES, int(size))
        return self._fill_once(want)

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        if size is None or size < 0:
            parts: list[bytes] = []
            while True:
                piece = self.read1(STREAM_CHUNK_BYTES)
                if not piece:
                    break
                parts.append(piece)
            return b"".join(parts)
        target = int(size)
        parts = []
        got = 0
        while got < target:
            piece = self.read1(target - got)
            if not piece:
                break
            parts.append(piece)
            got += len(piece)
        return b"".join(parts)

    def __getattr__(self, name: str):
        return getattr(self._rfile, name)


def _read_chunked_upload_body(
    rfile,
    spool,
    hasher,
    max_bytes: int,
    on_chunk_quota=None,
    *,
    deadline_mono: float | None = None,
    idle_timeout_sec: float | None = None,
    sock=None,
) -> tuple[int, int | None, str | None]:
    """
    Decode bounded HTTP/1.1 Transfer-Encoding: chunked request body directly into spool+hasher.
    Validates strict hex chunk size (`^[0-9A-Fa-f]{1,16}$`), enforces max_bytes, optional
    incremental quota callback, per-recv idle timeout, AND true per-recv monotonic wall-clock
    deadline BEFORE reading each packet so oversized/over-quota/stalled/slow-drip streams abort
    immediately and debit every spooled byte (H-08 / H-09 / R2-H2).
    Returns (total_bytes, error_status_or_None, error_message_or_None).
    """
    total = 0
    prev_timeout = None
    has_timeout_api = bool(sock is not None and hasattr(sock, "gettimeout") and hasattr(sock, "settimeout"))
    has_deadline_api = hasattr(rfile, "set_deadline")
    prev_rfile_deadline = getattr(rfile, "_deadline", None) if has_deadline_api else None
    prev_rfile_idle = getattr(rfile, "_max_idle_sec", None) if has_deadline_api else None
    eff_idle = max(0.05, float(idle_timeout_sec)) if idle_timeout_sec is not None else 30.0
    read1_fn = getattr(rfile, "read1", rfile.read)

    def _check_deadline() -> bool:
        if deadline_mono is None:
            if has_timeout_api and idle_timeout_sec is not None:
                try:
                    sock.settimeout(eff_idle)
                except OSError:
                    pass
            return True
        remaining_sec = deadline_mono - time.monotonic()
        if remaining_sec <= 0.0:
            return False
        if has_timeout_api:
            try:
                sock.settimeout(min(eff_idle, max(0.02, remaining_sec)))
            except OSError:
                pass
        return True

    try:
        if has_timeout_api:
            try:
                prev_timeout = sock.gettimeout()
            except OSError:
                has_timeout_api = False
        if has_deadline_api and (deadline_mono is not None or idle_timeout_sec is not None):
            rfile.set_deadline(deadline_mono, max_idle_sec=eff_idle)

        while True:
            if not _check_deadline():
                return total, 408, "Upload body read deadline exceeded."
            try:
                size_line = rfile.readline(256)
            except (TimeoutError, socket.timeout):
                return total, 408, "Upload body read timed out."
            except OSError:
                return total, 400, "Incomplete chunked upload body (client disconnected early)."
            if not size_line:
                return total, 400, "Incomplete chunked upload body (missing chunk size line)."
            if not size_line.endswith(b"\n"):
                return total, 400, "Malformed chunked upload header line (too long)."
            raw_size_tok = size_line.split(b";", 1)[0].strip()
            if not raw_size_tok or not raw_size_tok.isascii():
                return total, 400, "Malformed chunked transfer-encoding chunk size."
            size_str = raw_size_tok.decode("ascii")
            if not CHUNK_HEX_RE.match(size_str):
                return total, 400, "Malformed chunked transfer-encoding chunk size (strict hex required)."
            chunk_size = int(size_str, 16)
            if chunk_size == 0:
                # Consume optional trailers up to terminating CRLF (strictly bounded, fail-closed)
                terminated = False
                for _ in range(32):
                    if not _check_deadline():
                        return total, 408, "Upload body read deadline exceeded."
                    try:
                        trailer = rfile.readline(4096)
                    except (TimeoutError, socket.timeout):
                        return total, 408, "Upload body read timed out."
                    except OSError:
                        return total, 400, "Incomplete chunked upload trailers (client disconnected early)."
                    if not trailer:
                        return total, 400, "Incomplete chunked upload trailers (missing terminating CRLF)."
                    if not trailer.endswith(b"\n"):
                        return total, 400, "Malformed chunked upload trailer line (too long)."
                    if trailer in (b"\r\n", b"\n"):
                        terminated = True
                        break
                if not terminated:
                    return total, 400, "Malformed chunked upload (too many trailer lines)."
                break
            if total + chunk_size > max_bytes:
                return total, 413, f"Upload exceeds maximum allowed size ({max_bytes} bytes)."
            if callable(on_chunk_quota):
                ok_q, q_msg = on_chunk_quota(chunk_size)
                if not ok_q:
                    return total, 429, q_msg
            remaining = chunk_size
            while remaining > 0:
                if not _check_deadline():
                    return total, 408, "Upload body read deadline exceeded."
                try:
                    piece = read1_fn(min(STREAM_CHUNK_BYTES, remaining))
                except (TimeoutError, socket.timeout):
                    return total, 408, "Upload body read timed out."
                except OSError:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                if not piece:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                hasher.update(piece)
                spool.write(piece)
                remaining -= len(piece)
                total += len(piece)
            crlf = b""
            while len(crlf) < 2:
                if not _check_deadline():
                    return total, 408, "Upload body read deadline exceeded."
                try:
                    c_piece = read1_fn(2 - len(crlf))
                except (TimeoutError, socket.timeout):
                    return total, 408, "Upload body read timed out."
                except OSError:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                if not c_piece:
                    return total, 400, "Incomplete chunked upload body (client disconnected early)."
                crlf += c_piece
            if crlf != b"\r\n":
                return total, 400, "Malformed chunked upload (missing trailing CRLF after chunk data)."
        if total <= 0:
            return 0, 400, "Upload payload must be non-empty."
        return total, None, None
    finally:
        if has_deadline_api:
            rfile.set_deadline(prev_rfile_deadline, max_idle_sec=prev_rfile_idle)
        if has_timeout_api and sock is not None:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass
