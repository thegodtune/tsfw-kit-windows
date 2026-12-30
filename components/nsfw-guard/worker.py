"""nsfw-guard's classifier process: nsfw-guard.exe starts it and asks it
about one video at a time, over stdin and stdout, one JSON object per line.

  request:  {"id": 1, "op": "classify" | "confirm", "path": "...", "lane": "play" | "background"}
  reply:    {"id": 1, "result": {...}}  or  {"id": 1, "error": "..."}

The first line written is {"ready": true}, once both models are loaded.
Checks for a video that is being played ("play") never wait behind the
startup scan ("background"): each lane has its own thread. Diagnostics go to
stderr, which nsfw-guard.exe writes to its log.
"""

import ctypes
import json
import os
import queue
import sys
import threading
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import classifier  # noqa: E402

THREAD_PRIORITY_BELOW_NORMAL = -1
out_lock = threading.Lock()


def reply(obj):
    line = json.dumps(obj) + "\n"
    with out_lock:
        sys.stdout.write(line)
        sys.stdout.flush()


def lane(q, background):
    classifier.set_background(background)
    if background:
        k32 = ctypes.windll.kernel32
        k32.SetThreadPriority(k32.GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL)
    while True:
        req = q.get()
        try:
            if req["op"] == "confirm":
                confirmed, evidence = classifier.confirm(req["path"])
                result = {"confirmed": confirmed, "evidence": evidence}
            else:
                result = classifier.classify(req["path"])
            reply({"id": req["id"], "result": result})
        except Exception:
            print(f"check failed for {req.get('path')}:\n{traceback.format_exc()}", file=sys.stderr, flush=True)
            reply({"id": req["id"], "error": "check failed"})


def main():
    classifier._get_detector(False)
    classifier._get_detector(True)
    lanes = {"play": queue.Queue(), "background": queue.Queue()}
    for name, q in lanes.items():
        threading.Thread(target=lane, args=(q, name == "background"), daemon=True).start()
    reply({"ready": True})
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        lanes.get(req.get("lane"), lanes["background"]).put(req)
    # stdin closed: nsfw-guard.exe has gone. os._exit: a normal exit aborts
    # while onnxruntime threads are running.
    os._exit(0)


if __name__ == "__main__":
    main()
