"""DarkTool Engine - máy chủ WebSocket (FastAPI).

Chạy: python server.py  (lắng nghe duy nhất trên 127.0.0.1:8765)
- Chỉ chấp nhận kết nối từ origin hợp lệ (darktoolvn.onrender.com và localhost).
- Mọi lệnh đều cần ghép đôi bằng mã PIN 6 số in ra trong cửa sổ này.
"""
import asyncio
import json
import os
import shutil

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

import core

PORT = int(os.environ.get("DARKTOOL_PORT", "8765"))
EXTRA_ORIGINS = tuple(o.strip() for o in os.environ.get("DARKTOOL_ORIGINS", "").split(",") if o.strip())
ROOTS = core.load_roots()
PAIR = core.Pairing()
CLIENTS = {}  # ws -> {"authed": bool}
JM = None

app = FastAPI(title="DarkTool Engine", version=core.VERSION)


def err(code, message):
    return {"type": "error", "code": code, "message": message}


async def send(ws, obj):
    await ws.send_text(json.dumps(obj, ensure_ascii=False))


async def broadcast(event):
    dead = []
    for ws, st in list(CLIENTS.items()):
        if st["authed"]:
            try:
                await send(ws, event)
            except Exception:
                dead.append(ws)
    for ws in dead:
        CLIENTS.pop(ws, None)


def emit(event):
    asyncio.get_running_loop().create_task(broadcast(event))


@app.on_event("startup")
async def startup():
    global JM
    JM = core.JobManager(ROOTS, emit=emit)
    asyncio.create_task(JM.run_forever())


@app.get("/health")
def health():
    return {"ok": True, "version": core.VERSION,
            "ffmpeg": bool(shutil.which("ffmpeg")), "ffprobe": bool(shutil.which("ffprobe"))}


async def handle(ws, st, msg):
    typ = msg.get("type")
    if typ == "ping":
        return await send(ws, {"type": "pong", "t": msg.get("t")})
    if typ == "pair":
        try:
            token = PAIR.try_pair(msg.get("pin", ""))
        except core.EngineError as e:
            return await send(ws, err("pair_failed", str(e)))
        st["authed"] = True
        return await send(ws, {"type": "paired", "token": token, "version": core.VERSION})
    if typ == "auth":
        if PAIR.check(msg.get("token")):
            st["authed"] = True
            return await send(ws, {"type": "paired", "token": PAIR.token, "version": core.VERSION})
        return await send(ws, err("unauthorized", "Phiên ghép đôi không còn hợp lệ, hãy nhập lại PIN."))
    if not st["authed"]:
        return await send(ws, err("unauthorized", "Chưa ghép đôi. Nhập mã PIN hiển thị trên App máy tính."))
    try:
        if typ == "job":
            job = JM.submit(msg.get("action", ""), msg.get("params") or {})
            return await send(ws, {"type": "job_added", "job": job.public()})
        if typ == "cancel":
            JM.cancel(str(msg.get("job_id", "")))
            return None
        if typ == "prioritize":
            JM.prioritize(str(msg.get("job_id", "")))
            return None
        if typ == "list":
            return await send(ws, {"type": "job_list", "jobs": JM.list()})
        return await send(ws, err("unknown", f"Lệnh không được hỗ trợ: {typ}"))
    except core.EngineError as e:
        return await send(ws, err("rejected", str(e)))


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    if not core.origin_allowed(ws.headers.get("origin"), EXTRA_ORIGINS):
        await ws.close(code=1008)  # từ chối handshake với origin lạ
        return
    await ws.accept()
    st = {"authed": False}
    CLIENTS[ws] = st
    await send(ws, {"type": "hello", "version": core.VERSION, "ffmpeg": bool(JM and JM.ffmpeg), "paired": False})
    try:
        while True:
            raw = await ws.receive_text()
            try:
                msg = json.loads(raw)
            except ValueError:
                await send(ws, err("bad_json", "Dữ liệu gửi lên không đúng định dạng JSON."))
                continue
            if not isinstance(msg, dict):
                await send(ws, err("bad_json", "Mỗi lệnh phải là một đối tượng JSON."))
                continue
            await handle(ws, st, msg)
    except WebSocketDisconnect:
        pass
    finally:
        CLIENTS.pop(ws, None)


def banner():
    print("=" * 56)
    print(f" DarkTool Engine {core.VERSION}  |  http://127.0.0.1:{PORT}")
    print(f" Mã PIN ghép đôi: {PAIR.pin}")
    print(" Thư mục được phép:")
    for r in ROOTS:
        print("   -", r)
    print(" FFmpeg:", shutil.which("ffmpeg") or "CHƯA CÀI (cần cho cắt/chuyển/nén video)")
    print("=" * 56)


if __name__ == "__main__":
    banner()
    uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
