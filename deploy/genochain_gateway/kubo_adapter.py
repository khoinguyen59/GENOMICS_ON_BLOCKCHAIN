"""GenoChain gateway — Private Kubo HTTP RPC adapter.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import json
import secrets
import http.client
import urllib.request
import urllib.parse
import urllib.error
from ._common import (
    DEFAULT_KUBO_STREAM_TIMEOUT_SEC,
    MAX_STREAM_BYTES,
    MAX_UPLOAD_BYTES,
    STREAM_CHUNK_BYTES,
    redact_sensitive_url_text,
)
from .cid import _try_canonical_multihash, validate_cid
from .netutil import sanitize_upload_filename


class KuboHttpAdapter:
    """Private internal Kubo RPC adapter with true 64 KiB streaming read & upload (zero full-RAM buffer)."""

    def __init__(
        self,
        rpc_url: str = "http://127.0.0.1:5001",
        timeout_sec: float = 30.0,
        stream_timeout_sec: float = DEFAULT_KUBO_STREAM_TIMEOUT_SEC,
        gc_timeout_sec: float = 180.0,
        offline: bool = True,
    ):
        self.rpc_url = rpc_url.rstrip("/")
        self.timeout_sec = float(timeout_sec)
        # F51: Align large ciphertext stream/upload timeout (300s) with Caddyfile.example 300s read/write deadlines
        self.stream_timeout_sec = max(float(timeout_sec), float(stream_timeout_sec))
        self.gc_timeout_sec = max(float(timeout_sec), float(gc_timeout_sec))
        self.offline = bool(offline)

    def _open_post(self, path_and_query: str, *, timeout_sec: float | None = None):
        req = urllib.request.Request(f"{self.rpc_url}{path_and_query}", data=b"", method="POST")
        eff_timeout = self.timeout_sec if timeout_sec is None else float(timeout_sec)
        return urllib.request.urlopen(req, timeout=eff_timeout)

    def _post(
        self,
        path_and_query: str,
        *,
        timeout_sec: float | None = None,
        discard_body: bool = False,
    ) -> bytes:
        with self._open_post(path_and_query, timeout_sec=timeout_sec) as resp:
            if discard_body:
                while resp.read(STREAM_CHUNK_BYTES):
                    pass
                return b""
            chunks = []
            total = 0
            while True:
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STREAM_BYTES:
                    raise ValueError(f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes).")
                chunks.append(chunk)
            return b"".join(chunks)

    @staticmethod
    def _read_http_error(err: urllib.error.HTTPError) -> str:
        try:
            return err.read().decode("utf-8", errors="ignore").lower()
        finally:
            try:
                err.close()
            except Exception:
                pass

    def health_check(self) -> bool:
        try:
            self._post("/api/v0/version", timeout_sec=min(self.timeout_sec, 5.0))
            return True
        except Exception:
            return False

    def open_cid_stream(self, cid: str):
        """
        Open a live HTTP response stream to private Kubo for `cid` (/api/v0/cat?offline=true,
        falling back to /api/v0/block/get?offline=true for non-UnixFS codecs like DAG-CBOR).
        Caller is responsible for closing the returned response object.
        """
        clean = validate_cid(cid)
        params = {"arg": clean}
        if self.offline:
            params["offline"] = "true"
        q = urllib.parse.urlencode(params)
        try:
            return self._open_post(f"/api/v0/cat?{q}", timeout_sec=self.stream_timeout_sec)
        except urllib.error.HTTPError as err:
            body = self._read_http_error(err)
            if err.code == 404 or "not found" in body or "could not find" in body:
                raise FileNotFoundError(f"CID {clean} is not present in local private Kubo blockstore.") from err
            if (
                "unknown node type" in body
                or "unrecognized node type" in body
                or "expected protobuf" in body
                or "proto:" in body
                or "not a file" in body
                or "dag node is a directory" in body
                or "operation not supported" in body
            ):
                try:
                    return self._open_post(f"/api/v0/block/get?{q}", timeout_sec=self.stream_timeout_sec)
                except urllib.error.HTTPError as blk_err:
                    blk_body = self._read_http_error(blk_err)
                    if blk_err.code == 404 or "not found" in blk_body or "could not find" in blk_body:
                        raise FileNotFoundError(
                            f"CID {clean} is not present in local private Kubo blockstore."
                        ) from blk_err
                    raise
            raise

    def cat_cid(self, cid: str) -> bytes:
        resp = self.open_cid_stream(cid)
        try:
            chunks = []
            total = 0
            while True:
                chunk = resp.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STREAM_BYTES:
                    raise ValueError(f"IPFS object exceeds maximum allowed stream size ({MAX_STREAM_BYTES} bytes).")
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            try:
                resp.close()
            except Exception:
                pass

    def add_stream(
        self,
        stream,
        filename: str,
        content_length: int,
        *,
        cid_version: int = 1,
        pin: bool = True,
        only_hash: bool = False,
        timeout_sec: float | None = None,
    ) -> dict:
        """
        Stream-upload a bounded file object to private Kubo /api/v0/add?pin=<bool>&cid-version=1
        (or only-hash=true for zero-block-write CID precomputation) in 64 KiB chunks.
        """
        safe_name = sanitize_upload_filename(filename)
        if content_length < 0 or content_length > MAX_UPLOAD_BYTES:
            raise ValueError(f"Upload size {content_length} exceeds MAX_UPLOAD_BYTES ({MAX_UPLOAD_BYTES}).")
        parsed = urllib.parse.urlparse(self.rpc_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid Kubo RPC URL: {redact_sensitive_url_text(self.rpc_url)}")

        boundary = f"----GenoChainBoundary{secrets.token_hex(16)}"
        prefix = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="{safe_name}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        suffix = f"\r\n--{boundary}--\r\n".encode("utf-8")
        total_body_len = len(prefix) + int(content_length) + len(suffix)

        base_path = parsed.path.rstrip("/")
        params = {
            "pin": "true" if (pin and not only_hash) else "false",
            "cid-version": str(int(cid_version)),
        }
        if only_hash:
            params["only-hash"] = "true"
        q = urllib.parse.urlencode(params)
        target_path = f"{base_path}/api/v0/add?{q}"

        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        eff_add_timeout = self.stream_timeout_sec if timeout_sec is None else max(self.timeout_sec, float(timeout_sec))
        conn = conn_cls(parsed.hostname, port, timeout=eff_add_timeout)
        try:
            conn.putrequest("POST", target_path)
            conn.putheader("Content-Type", f"multipart/form-data; boundary={boundary}")
            conn.putheader("Content-Length", str(total_body_len))
            conn.endheaders()
            conn.send(prefix)
            remaining = int(content_length)
            while remaining > 0:
                chunk = stream.read(min(STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    raise IOError("Unexpected EOF while streaming upload payload to Kubo.")
                conn.send(chunk)
                remaining -= len(chunk)
            conn.send(suffix)
            resp = conn.getresponse()
            raw_body = resp.read(65536).decode("utf-8", errors="replace")
            if resp.status != 200:
                raise RuntimeError(f"Kubo /api/v0/add failed (HTTP {resp.status}): {raw_body[:240]}")
            # Kubo may emit newline-delimited JSON objects; parse the last non-empty JSON line
            lines = [ln.strip() for ln in raw_body.splitlines() if ln.strip()]
            payload = json.loads(lines[-1]) if lines else {}
            cid = validate_cid(str(payload.get("Hash") or ""))
            size_val = int(payload.get("Size") or content_length)
            return {"cid": cid, "size": size_val}
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def pin_cid(self, cid: str) -> bool:
        """Recursively pin an already-added CID in private Kubo strictly after provenance authorization."""
        clean = validate_cid(cid)
        q = urllib.parse.urlencode({"arg": clean, "recursive": "true"})
        self._post(f"/api/v0/pin/add?{q}")
        return True

    def unpin_cid(self, cid: str) -> bool:
        clean = validate_cid(cid)
        q = urllib.parse.urlencode({"arg": clean})
        try:
            self._post(f"/api/v0/pin/rm?{q}")
            return True
        except urllib.error.HTTPError as err:
            body = self._read_http_error(err)
            if "not pinned" in body:
                return False
            raise

    def list_dag_refs(
        self,
        cid: str,
        *,
        max_refs: int = 4096,
        max_depth: int = 16,
        max_response_bytes: int = 4 * 1024 * 1024,
        timeout_sec: float | None = None,
    ) -> list[str]:
        """
        F54: Bounded UnixFS DAG-PB child link traversal via Kubo /api/v0/refs?arg=<cid>&recursive=true&offline=true.
        Returns child CID strings so PublicMetadataCatalogIndex indexes all > 256 KiB ciphertext child
        leaves into _private_mhs and blocks unauthenticated aliasing via fake metadataCid.
        Passes offline=true when self.offline is enabled (preventing 15s bitswap hang DoS on unpinned CIDs)
        and raises on Kubo NDJSON {"Err": "..."} payloads so missing/errored lookups never poison caches.
        """
        clean = validate_cid(cid)
        params = {
            "arg": clean,
            "recursive": "true",
            "unique": "true",
            "max-depth": str(max(1, int(max_depth))),
        }
        if self.offline:
            params["offline"] = "true"
        q = urllib.parse.urlencode(params)
        eff_timeout = min(self.timeout_sec, 15.0) if timeout_sec is None else float(timeout_sec)
        refs: list[str] = []
        seen: set[str] = set()
        total_bytes = 0
        try:
            resp_ctx = self._open_post(f"/api/v0/refs?{q}", timeout_sec=eff_timeout)
        except urllib.error.HTTPError as exc:
            err_body = self._read_http_error(exc)
            if (
                exc.code == 404
                or "not found" in err_body
                or "could not find" in err_body
                or "block was not found" in err_body
            ):
                raise FileNotFoundError(
                    f"CID {clean} is not present in local private Kubo blockstore."
                ) from exc
            raise
        with resp_ctx as resp:
            while len(refs) < max_refs and total_bytes < max_response_bytes:
                line = resp.readline(65_536)
                if not line:
                    break
                total_bytes += len(line)
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    entry = json.loads(text)
                except Exception:
                    continue
                if not isinstance(entry, dict):
                    continue
                err_msg = str(entry.get("Err") or "").strip()
                if err_msg:
                    err_l = err_msg.lower()
                    if not refs and ("not found" in err_l or "could not find" in err_l or "block was not found" in err_l):
                        raise FileNotFoundError(f"CID {clean} is not present in local private Kubo blockstore.")
                    raise RuntimeError(f"Kubo /api/v0/refs error for {clean}: {err_msg[:200]}")
                ref_cid = str(entry.get("Ref") or "").strip()
                if not ref_cid or ref_cid in seen:
                    continue
                if _try_canonical_multihash(ref_cid) is not None:
                    seen.add(ref_cid)
                    refs.append(ref_cid)
        return refs

    def list_recursive_pins(self) -> list[str]:
        """List all recursively pinned CIDs on private Kubo so multihash aliases can be unpinned together.
        Raises on transient Kubo HTTP/socket/JSON faults so GDPR erasure retries cleanly instead of marking erased."""
        raw = self._post("/api/v0/pin/ls?type=recursive", timeout_sec=min(self.timeout_sec, 15.0))
        payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        if not isinstance(payload, dict):
            raise RuntimeError("Unexpected non-object JSON payload from Kubo /api/v0/pin/ls.")
        keys = payload.get("Keys")
        if keys is None:
            return []
        if not isinstance(keys, dict):
            raise RuntimeError("Unexpected Keys field in Kubo /api/v0/pin/ls response.")
        return [str(k) for k in keys.keys()]

    def repo_stat_bytes(self) -> int | None:
        """Query live private Kubo repository disk size in bytes for global pinned cap enforcement."""
        try:
            raw = self._post("/api/v0/repo/stat?size-only=true", timeout_sec=min(self.timeout_sec, 5.0))
            payload = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
            if "RepoSize" in payload:
                return max(0, int(payload["RepoSize"]))
        except Exception:
            pass
        return None

    def run_gc(self) -> bool:
        self._post("/api/v0/repo/gc?quiet=true", timeout_sec=self.gc_timeout_sec, discard_body=True)
        return True
