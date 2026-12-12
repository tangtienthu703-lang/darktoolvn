"""DarkTool Engine - lõi xử lý.

Không phụ thuộc FastAPI nên có thể kiểm thử độc lập. Server WebSocket nằm ở server.py.
Chỉ chạy FFmpeg với danh sách tham số (không qua shell), và chỉ thao tác trong các thư mục được phép.
"""
from __future__ import annotations

import asyncio
import os
import platform
import re
import secrets
import shutil
import subprocess
import time
import uuid
from collections import deque
from pathlib import Path

VERSION = "1.0.0"
MAX_QUEUE = 20
PIN_MAX_FAILS = 5
PIN_LOCK_SECONDS = 60
LOCAL_ORIGIN_RE = re.compile(r"^https?://(localhost|127\.0\.0\.1)(:\d{1,5})?$")
DEFAULT_ORIGINS = frozenset({"https://darktoolvn.onrender.com"})
MEDIA_EXT = {".mp4", ".mkv", ".mov", ".webm", ".avi", ".mp3", ".wav", ".m4a"}
CONVERT = {
    "mp4": ["-c:v", "libx264", "-preset", "medium", "-crf", "23", "-c:a", "aac"],
    "webm": ["-c:v", "libvpx-vp9", "-b:v", "0", "-crf", "32", "-c:a", "libopus"],
    "mp3": ["-vn", "-c:a", "libmp3lame", "-q:a", "2"],
    "gif": ["-vf", "fps=12,scale=480:-1:flags=lanczos"],
}
PRESETS = ("ultrafast", "superfast", "veryfast", "faster", "fast", "medium", "slow")
ACTIONS = ("ffmpeg.cut", "ffmpeg.convert", "ffmpeg.compress", "sysinfo")
TIME_RE = re.compile(r"time=(\d+):(\d+):(\d+(?:\.\d+)?)")


class EngineError(Exception):
    """Lỗi do người dùng gây ra hoặc do điều kiện không đạt; thông báo hiển thị nguyên văn."""


# ---------- Kiểm soát origin ----------
def origin_allowed(origin, extra=()):
    if not origin:
        return False
    if origin in DEFAULT_ORIGINS or origin in extra:
        return True
    return bool(LOCAL_ORIGIN_RE.match(origin))


# ---------- Thư mục được phép ----------
def default_roots(home=None):
    h = Path(home) if home else Path.home()
    return [h / name for name in ("Videos", "Downloads", "Pictures", "Desktop", "Documents")]


def load_roots(env=None):
    env = os.environ if env is None else env
    raw = env.get("DARKTOOL_ROOTS", "")
    paths = [Path(p) for p in raw.split(os.pathsep) if p.strip()]
    return [p.resolve() for p in (paths or default_roots())]


def expand(raw):
    return Path(os.path.expandvars(os.path.expanduser(str(raw).strip()))).resolve()


def check_inside(p, roots):
    if not any(p == r or p.is_relative_to(r) for r in roots):
        raise EngineError("Đường dẫn nằm ngoài các thư mục được phép: " + str(p))


def input_file(raw, roots):
    if raw is None or not str(raw).strip():
        raise EngineError("Thiếu đường dẫn file đầu vào.")
    p = expand(raw)
    check_inside(p, roots)
    if not p.is_file():
        raise EngineError("Không tìm thấy file: " + str(p))
    if p.suffix.lower() not in MEDIA_EXT:
        raise EngineError("Định dạng file chưa được hỗ trợ: " + (p.suffix or "(không có đuôi)"))
    return p


def output_file(raw, roots, default, overwrite):
    p = expand(raw) if raw is not None and str(raw).strip() else default.resolve()
    check_inside(p, roots)
    if not p.parent.is_dir():
        raise EngineError("Thư mục đầu ra không tồn tại: " + str(p.parent))
    if p.exists() and not overwrite:
        raise EngineError("File đầu ra đã tồn tại. Bật 'ghi đè' nếu muốn thay thế: " + str(p))
    return p


# ---------- Ghép đôi bằng PIN ----------
class Pairing:
    def __init__(self, pin=None, token=None, clock=time.monotonic):
        self.pin = pin or f"{secrets.randbelow(10 ** 6):06d}"
        self.token = token or secrets.token_urlsafe(24)
        self.fails = 0
        self.locked_until = 0.0
        self.clock = clock

    def try_pair(self, pin):
        now = self.clock()
        if now < self.locked_until:
            raise EngineError(f"Nhập sai quá nhiều lần. Thử lại sau {int(self.locked_until - now)} giây.")
        if secrets.compare_digest(str(pin).encode(), self.pin.encode()):
            self.fails = 0
            return self.token
        self.fails += 1
        if self.fails >= PIN_MAX_FAILS:
            self.locked_until = now + PIN_LOCK_SECONDS
            self.fails = 0
        raise EngineError("Mã PIN không đúng.")

    def check(self, token):
        return bool(token) and secrets.compare_digest(str(token).encode(), self.token.encode())


# ---------- Dựng tham số FFmpeg (không qua shell) ----------
def to_seconds(value, name):
    try:
        x = float(value)
    except (TypeError, ValueError):
        raise EngineError(f"{name} phải là số giây.")
    if x < 0:
        raise EngineError(f"{name} không được âm.")
    return x


def build_cut(inp, out, start, end, overwrite):
    if end is not None and end <= start:
        raise EngineError("Thời điểm kết thúc phải lớn hơn thời điểm bắt đầu.")
    args = ["-hide_banner", "-nostdin", "-y" if overwrite else "-n"]
    if start:
        args += ["-ss", f"{start:.3f}"]
    args += ["-i", str(inp)]
    if end is not None:
        args += ["-t", f"{end - start:.3f}"]
    args += ["-c", "copy", str(out)]
    return args


def build_convert(inp, out, fmt, overwrite):
    if fmt not in CONVERT:
        raise EngineError("Định dạng đích không được hỗ trợ: " + str(fmt))
    return ["-hide_banner", "-nostdin", "-y" if overwrite else "-n", "-i", str(inp), *CONVERT[fmt], str(out)]


def build_compress(inp, out, crf, preset, height, overwrite):
    try:
        crf = int(crf)
    except (TypeError, ValueError):
        raise EngineError("CRF phải là số nguyên từ 18 đến 35.")
    if not 18 <= crf <= 35:
        raise EngineError("CRF phải từ 18 đến 35.")
    if preset not in PRESETS:
        raise EngineError("Tốc độ nén không hợp lệ.")
    args = ["-hide_banner", "-nostdin", "-y" if overwrite else "-n", "-i", str(inp)]
    if height:
        try:
            h = int(height)
        except (TypeError, ValueError):
            raise EngineError("Chiều cao phải là số nguyên.")
        if not 240 <= h <= 2160:
            raise EngineError("Chiều cao phải từ 240 đến 2160.")
        args += ["-vf", f"scale=-2:{h}"]
    args += ["-c:v", "libx264", "-preset", preset, "-crf", str(crf), "-c:a", "aac", "-b:a", "128k", str(out)]
    return args


def parse_time(line):
    m = TIME_RE.search(line)
    if not m:
        return None
    h, mi, s = m.groups()
    return int(h) * 3600 + int(mi) * 60 + float(s)


# ---------- Thông tin máy ----------
def query_gpu():
    smi = shutil.which("nvidia-smi")
    if not smi:
        return []
    try:
        r = subprocess.run([smi, "--query-gpu=name,utilization.gpu,memory.used,memory.total",
                            "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=3)
    except Exception:
        return []
    gpus = []
    for line in r.stdout.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) == 4:
            gpus.append({"name": parts[0], "util": parts[1], "mem_used_mb": parts[2], "mem_total_mb": parts[3]})
    return gpus


def collect_sysinfo():
    info = {"platform": platform.platform(), "cpu_count": os.cpu_count(), "python": platform.python_version()}
    try:
        import psutil
    except ImportError:
        info["note"] = "Chưa cài psutil nên chỉ có thông tin cơ bản. Chạy: pip install psutil"
        return info
    info["cpu_percent"] = psutil.cpu_percent(interval=0.5)
    vm = psutil.virtual_memory()
    info["ram"] = {"total": vm.total, "used": vm.used, "percent": vm.percent}
    disks = []
    for part in psutil.disk_partitions(all=False)[:8]:
        try:
            du = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        disks.append({"mount": part.mountpoint, "total": du.total, "used": du.used, "percent": du.percent})
    info["disks"] = disks
    nio = psutil.net_io_counters()
    info["net"] = {"sent": nio.bytes_sent, "recv": nio.bytes_recv}
    info["gpu"] = query_gpu()
    return info


# ---------- Tác vụ và hàng đợi ----------
class Job:
    def __init__(self, action, params):
        self.id = uuid.uuid4().hex[:10]
        self.action = action
        self.params = params
        self.status = "queued"
        self.progress = None
        self.message = "Đang chờ"
        self.result = None
        self.logs = deque(maxlen=300)
        self.created = time.time()
        self.input_path = None
        self.output = None
        self.args = None
        self.total = None
        self.created_output = False
        self.cancel_requested = False
        self.proc = None

    def public(self):
        return {"id": self.id, "action": self.action, "params": self.params, "status": self.status,
                "progress": self.progress, "message": self.message, "result": self.result,
                "output": str(self.output) if self.output else None, "logs": list(self.logs)[-80:]}


async def probe_duration(ffprobe, path):
    proc = await asyncio.create_subprocess_exec(
        ffprobe, "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1", str(path),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await proc.communicate()
    try:
        return float(out.decode().strip())
    except ValueError:
        return None


class JobManager:
    def __init__(self, roots, ffmpeg=None, ffprobe=None, emit=None):
        self.roots = roots
        self.ffmpeg = ffmpeg or shutil.which("ffmpeg")
        self.ffprobe = ffprobe or shutil.which("ffprobe")
        self.emit = emit or (lambda ev: None)
        self.jobs = {}
        self.queue = []
        self.wake = None
        self._last_emit = {}

    def _send(self, job, force=False):
        now = time.monotonic()
        if force or now - self._last_emit.get(job.id, 0) >= 0.25:
            self._last_emit[job.id] = now
            self.emit({"type": "job_update", "job": job.public()})

    def submit(self, action, params):
        if action not in ACTIONS:
            raise EngineError("Tác vụ không được hỗ trợ: " + str(action))
        if len(self.queue) >= MAX_QUEUE:
            raise EngineError("Hàng đợi đã đầy, chờ bớt tác vụ rồi thử lại.")
        params = dict(params or {})
        if action == "sysinfo":
            job = Job(action, {})
        else:
            if not self.ffmpeg:
                raise EngineError("Chưa cài FFmpeg hoặc chưa thêm vào PATH.")
            overwrite = bool(params.get("overwrite", False))
            inp = input_file(params.get("input"), self.roots)
            if action == "ffmpeg.cut":
                start = to_seconds(params.get("start") or 0, "Thời điểm bắt đầu")
                end = None if params.get("end") in (None, "") else to_seconds(params.get("end"), "Thời điểm kết thúc")
                out = output_file(params.get("output"), self.roots, inp.with_name(f"{inp.stem}_cut{inp.suffix}"), overwrite)
                args = build_cut(inp, out, start, end, overwrite)
                opts = {"start": start, "end": end}
            elif action == "ffmpeg.convert":
                fmt = str(params.get("format") or "mp4").lower()
                if fmt not in CONVERT:
                    raise EngineError("Định dạng đích không được hỗ trợ: " + fmt)
                out = output_file(params.get("output"), self.roots, inp.with_name(f"{inp.stem}_converted.{fmt}"), overwrite)
                args = build_convert(inp, out, fmt, overwrite)
                opts = {"format": fmt}
            else:
                out = output_file(params.get("output"), self.roots, inp.with_name(f"{inp.stem}_compressed.mp4"), overwrite)
                args = build_compress(inp, out, params.get("crf", 28), params.get("preset", "medium"),
                                      params.get("height"), overwrite)
                opts = {"crf": int(params.get("crf", 28)), "preset": params.get("preset", "medium"),
                        "height": params.get("height") or None}
            job = Job(action, {"input": str(inp), "output": str(out), "overwrite": overwrite, **opts})
            job.input_path, job.output, job.args = inp, out, args
        self.jobs[job.id] = job
        self.queue.append(job.id)
        self._send(job, force=True)
        if self.wake:
            self.wake.set()
        return job

    def list(self):
        return [j.public() for j in self.jobs.values()]

    def prioritize(self, jid):
        job = self.jobs.get(jid)
        if not job:
            raise EngineError("Không tìm thấy tác vụ.")
        if jid in self.queue:
            self.queue.remove(jid)
            self.queue.insert(0, jid)
        self._send(job, force=True)

    def cancel(self, jid):
        job = self.jobs.get(jid)
        if not job:
            raise EngineError("Không tìm thấy tác vụ.")
        if job.status == "queued":
            if jid in self.queue:
                self.queue.remove(jid)
            job.status, job.message = "cancelled", "Đã hủy trước khi chạy"
            self._send(job, force=True)
        elif job.status == "running":
            job.cancel_requested = True
            job.message = "Đang hủy..."
            if job.proc and job.proc.returncode is None:
                job.proc.terminate()
            self._send(job, force=True)
        else:
            raise EngineError("Tác vụ đã kết thúc, không thể hủy.")

    async def run_forever(self):
        self.wake = asyncio.Event()
        while True:
            if not self.queue:
                self.wake.clear()
                await self.wake.wait()
                continue
            jid = self.queue.pop(0)
            job = self.jobs.get(jid)
            if job and job.status == "queued":
                await self._run(job)

    async def _run(self, job):
        job.status, job.message = "running", "Đang xử lý"
        self._send(job, force=True)
        try:
            if job.action == "sysinfo":
                job.result = await asyncio.to_thread(collect_sysinfo)
                job.status, job.progress, job.message = "done", 100.0, "Xong"
            else:
                await self._ffmpeg(job)
        except EngineError as e:
            job.status, job.message = "error", str(e)
        except Exception as e:  # không để lỗi làm dừng hàng đợi
            job.status, job.message = "error", "Lỗi không mong đợi: " + str(e)
        finally:
            job.proc = None
            self._send(job, force=True)

    async def _ffmpeg(self, job):
        total = await probe_duration(self.ffprobe, job.input_path) if self.ffprobe else None
        if job.action == "ffmpeg.cut":
            s = job.params.get("start") or 0
            e = job.params.get("end")
            if e is not None:
                total = e - s
            elif total:
                total = max(total - s, 0.001)
        job.total = total
        out = job.output
        job.created_output = not out.exists()
        job.logs.append("$ ffmpeg " + " ".join(job.args))
        proc = await asyncio.create_subprocess_exec(
            self.ffmpeg, *job.args,
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        job.proc = proc
        buf = ""
        while True:
            chunk = await proc.stderr.read(512)
            if not chunk:
                break
            buf += chunk.decode("utf-8", "replace")
            parts = re.split(r"[\r\n]", buf)
            buf = parts.pop()
            for line in parts:
                line = line.strip()
                if not line:
                    continue
                t = parse_time(line)
                if t is not None and job.total:
                    job.progress = round(min(99.0, t / job.total * 100), 1)
                    self._send(job)
                job.logs.append(line[-300:])
        rc = await proc.wait()
        if job.cancel_requested:
            job.status, job.message = "cancelled", "Đã hủy"
            if job.created_output and out.exists():
                out.unlink()
        elif rc == 0:
            job.status, job.progress, job.message = "done", 100.0, "Hoàn thành"
            job.result = {"output": str(out), "size": out.stat().st_size}
        else:
            job.status, job.message = "error", f"FFmpeg lỗi (mã {rc}). Xem log để biết chi tiết."
