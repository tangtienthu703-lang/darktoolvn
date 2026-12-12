"""Kiểm thử lõi DarkTool Engine. Chạy: python -m unittest -v test_core"""
import asyncio
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

import core


def encoders():
    if not shutil.which("ffmpeg"):
        return set()
    out = subprocess.run(["ffmpeg", "-hide_banner", "-encoders"], capture_output=True, text=True).stdout
    names = set()
    for line in out.splitlines():
        parts = line.split()
        if line.startswith(" ") and len(parts) >= 2:
            names.add(parts[1])
    return names


class Pure(unittest.TestCase):
    def test_origin(self):
        self.assertTrue(core.origin_allowed("https://darktoolvn.onrender.com"))
        self.assertTrue(core.origin_allowed("http://localhost:3000"))
        self.assertTrue(core.origin_allowed("http://127.0.0.1:8080"))
        self.assertFalse(core.origin_allowed("https://evil.example"))
        self.assertFalse(core.origin_allowed("https://darktoolvn.onrender.com.evil.example"))
        self.assertFalse(core.origin_allowed(None))

    def test_pin_and_lockout(self):
        t = [0.0]
        p = core.Pairing(pin="123456", token="tok", clock=lambda: t[0])
        with self.assertRaises(core.EngineError):
            p.try_pair("000000")
        self.assertEqual(p.try_pair("123456"), "tok")
        self.assertTrue(p.check("tok"))
        self.assertFalse(p.check("sai"))
        self.assertFalse(p.check(None))
        for _ in range(core.PIN_MAX_FAILS):
            with self.assertRaises(core.EngineError):
                p.try_pair("000000")
        with self.assertRaises(core.EngineError) as ctx:
            p.try_pair("123456")  # đang bị khóa, dù PIN đúng
        self.assertIn("Thử lại sau", str(ctx.exception))
        t[0] = core.PIN_LOCK_SECONDS + 1
        self.assertEqual(p.try_pair("123456"), "tok")

    def test_paths_must_be_inside_roots(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            inside = root / "a.mp4"
            inside.write_bytes(b"x")
            self.assertEqual(core.input_file(str(inside), [root]), inside.resolve())
            with self.assertRaises(core.EngineError):
                core.input_file(str(root / ".." / "a.mp4"), [root])
            with self.assertRaises(core.EngineError):
                core.input_file("/etc/passwd", [root])
            with self.assertRaises(core.EngineError):
                core.input_file(str(root / "khong-co.mp4"), [root])
            (root / "a.exe").write_bytes(b"x")
            with self.assertRaises(core.EngineError):
                core.input_file(str(root / "a.exe"), [root])

    def test_output_overwrite_rule(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            (root / "b.mp4").write_bytes(b"x")
            with self.assertRaises(core.EngineError):
                core.output_file(str(root / "b.mp4"), [root], root / "c.mp4", False)
            self.assertEqual(core.output_file(str(root / "b.mp4"), [root], root / "c.mp4", True), (root / "b.mp4").resolve())

    def test_build_args(self):
        i, o = Path("in.mp4"), Path("out.mp4")
        cut = core.build_cut(i, o, 2.0, 7.5, False)
        self.assertIn("-c", cut); self.assertIn("copy", cut)
        self.assertEqual(cut[cut.index("-t") + 1], "5.500")
        with self.assertRaises(core.EngineError):
            core.build_cut(i, o, 5.0, 3.0, False)
        self.assertIn("-n", core.build_convert(i, o, "mp4", False))
        self.assertIn("-y", core.build_convert(i, o, "mp4", True))
        with self.assertRaises(core.EngineError):
            core.build_convert(i, o, "exe", False)
        c = core.build_compress(i, o, 28, "medium", 720, False)
        self.assertIn("scale=-2:720", c)
        with self.assertRaises(core.EngineError):
            core.build_compress(i, o, 5, "medium", None, False)
        with self.assertRaises(core.EngineError):
            core.build_compress(i, o, 28, "rm -rf", None, False)

    def test_progress_parse(self):
        self.assertAlmostEqual(core.parse_time("frame=  12 fps=0 time=00:01:30.50 bitrate=1"), 90.5)
        self.assertIsNone(core.parse_time("no time here"))

    def test_sysinfo_always_returns_dict(self):
        info = core.collect_sysinfo()
        self.assertIn("platform", info)
        self.assertTrue("cpu_percent" in info or "note" in info)


@unittest.skipUnless(shutil.which("ffmpeg") and shutil.which("ffprobe"), "cần ffmpeg và ffprobe")
class Jobs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.enc = encoders()
        cls.tmp = Path(tempfile.mkdtemp()).resolve()
        cls.src = cls.tmp / "src.mp4"
        cls.long = cls.tmp / "long.mp4"
        vcodec = "libx264" if "libx264" in cls.enc else "mpeg4"
        for path, dur in ((cls.src, 4), (cls.long, 60)):
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i", f"testsrc=duration={dur}:size=320x240:rate=25",
                            "-f", "lavfi", "-i", f"sine=frequency=440:duration={dur}", "-c:v", vcodec,
                            "-c:a", "aac", str(path)], check=True)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_async(self, coro_fn):
        return asyncio.run(coro_fn())

    def wait_done(self, jm, jid, timeout=120):
        end = time.time() + timeout
        while time.time() < end:
            j = jm.jobs[jid]
            if j.status not in ("queued", "running"):
                return j
            time.sleep(0.05)
        self.fail("tác vụ không kết thúc")

    def test_cut_convert_compress_and_events(self):
        if "libx264" not in self.enc:
            self.skipTest("thiếu libx264")
        async def main():
            events = []
            jm = core.JobManager([self.tmp], emit=events.append)
            worker = asyncio.create_task(jm.run_forever())
            cut = jm.submit("ffmpeg.cut", {"input": str(self.src), "start": 1, "end": 3})
            conv = jm.submit("ffmpeg.convert", {"input": str(self.src), "format": "mp3"})
            comp = jm.submit("ffmpeg.compress", {"input": str(self.src), "crf": 30, "preset": "ultrafast", "height": 240})
            await asyncio.sleep(0)
            results = {}
            for j in (cut, conv, comp):
                while jm.jobs[j.id].status in ("queued", "running"):
                    await asyncio.sleep(0.05)
                results[j.action] = jm.jobs[j.id]
            worker.cancel()
            return results, events
        results, events = self.run_async(main)
        for action, job in results.items():
            self.assertEqual(job.status, "done", f"{action}: {job.message} | {list(job.logs)[-3:]}")
            self.assertTrue(Path(job.output).exists())
        self.assertGreater(Path(results["ffmpeg.cut"].output).stat().st_size, 0)
        dur = float(subprocess.run(["ffprobe", "-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1",
                                    results["ffmpeg.cut"].output], capture_output=True, text=True).stdout)
        self.assertLess(abs(dur - 2.0), 0.6)
        self.assertTrue(any(e["type"] == "job_update" for e in events))

    def test_queue_priority_and_cancel_queued(self):
        async def main():
            jm = core.JobManager([self.tmp], emit=lambda e: None)
            worker = asyncio.create_task(jm.run_forever())
            a = jm.submit("sysinfo", {})
            b = jm.submit("sysinfo", {})
            c = jm.submit("sysinfo", {})
            jm.prioritize(c.id)
            self.assertEqual(jm.queue[0], c.id)
            jm.cancel(b.id)
            self.assertNotIn(b.id, jm.queue)
            while any(jm.jobs[j].status in ("queued", "running") for j in (a.id, c.id)):
                await asyncio.sleep(0.05)
            worker.cancel()
            return jm, a, b, c
        jm, a, b, c = self.run_async(main)
        self.assertEqual(jm.jobs[b.id].status, "cancelled")
        self.assertEqual(jm.jobs[a.id].status, "done")
        self.assertEqual(jm.jobs[c.id].status, "done")

    def test_cancel_running_removes_partial_output(self):
        if "libx264" not in self.enc:
            self.skipTest("thiếu libx264")
        async def main():
            jm = core.JobManager([self.tmp], emit=lambda e: None)
            worker = asyncio.create_task(jm.run_forever())
            job = jm.submit("ffmpeg.compress", {"input": str(self.long), "crf": 35, "preset": "slow", "output": str(self.tmp / "dang_nen.mp4")})
            while jm.jobs[job.id].status != "running":
                await asyncio.sleep(0.02)
            await asyncio.sleep(0.6)
            jm.cancel(job.id)
            while jm.jobs[job.id].status == "running":
                await asyncio.sleep(0.05)
            worker.cancel()
            return jm, job
        jm, job = self.run_async(main)
        self.assertEqual(job.status, "cancelled")
        self.assertFalse((self.tmp / "dang_nen.mp4").exists(), "file dở dang phải bị xóa khi hủy")

    def test_bad_inputs_rejected_at_submit(self):
        jm = core.JobManager([self.tmp], emit=lambda e: None)
        with self.assertRaises(core.EngineError):
            jm.submit("ffmpeg.cut", {"input": "/etc/hosts"})
        with self.assertRaises(core.EngineError):
            jm.submit("ffmpeg.convert", {"input": str(self.src), "format": "exe"})
        with self.assertRaises(core.EngineError):
            jm.submit("rm", {})
        with self.assertRaises(core.EngineError):
            jm.submit("ffmpeg.compress", {"input": str(self.src), "crf": 99})


if __name__ == "__main__":
    unittest.main()
