"""Task orchestrator: queue, unique IDs, timeouts, retry with backoff,
checkpoints, concurrency cap, graceful cancellation, honest status.

A task is a subprocess. Success is NEVER assumed from spawn: the recorded
status comes from the actual exit code, and output tails are kept for audit.
State persists to a JSON checkpoint file so an interrupted run can resume
inspection (completed tasks are not silently re-run).
"""
import json, os, subprocess, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor
from .exceptions import TaskError
from .logging_setup import get_logger

TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED", "TIMED_OUT")

class Task:
    def __init__(self, argv, name=None, timeout=300, retries=0, backoff=2.0):
        self.id = uuid.uuid4().hex[:12]
        self.name = name or (argv[0] if argv else "task")
        self.argv = list(argv)
        self.timeout = timeout
        self.retries = retries
        self.backoff = backoff
        self.status = "QUEUED"
        self.attempts = 0
        self.exit_code = None
        self.started_at = None
        self.ended_at = None
        self.stdout_tail = ""
        self.stderr_tail = ""
        self.error = None
    def to_dict(self):
        return {k: getattr(self, k) for k in
                ("id", "name", "argv", "timeout", "retries", "status",
                 "attempts", "exit_code", "started_at", "ended_at",
                 "stdout_tail", "stderr_tail", "error")}

class Orchestrator:
    def __init__(self, max_workers=2, checkpoint_file=None, logger=None):
        self.max_workers = max(1, int(max_workers))
        self.checkpoint_file = checkpoint_file
        self.log = logger or get_logger("orchestrator")
        self.tasks = {}
        self._cancel = threading.Event()
        self._save_lock = threading.Lock()
        if checkpoint_file and os.path.exists(checkpoint_file):
            self._restore(checkpoint_file)

    def _restore(self, path):
        try:
            with open(path, encoding="utf-8") as fh:
                for rec in json.load(fh):
                    t = Task(rec["argv"], rec.get("name"), rec.get("timeout", 300))
                    for k, v in rec.items():
                        setattr(t, k, v)
                    if t.status not in TERMINAL:
                        t.status = "INTERRUPTED"  # honest: we did not finish it
                    self.tasks[t.id] = t
        except (OSError, json.JSONDecodeError, KeyError):
            pass  # a corrupt checkpoint must not crash the engine; tasks start fresh

    def _save(self):
        if not self.checkpoint_file:
            return
        # Locked + unique tmp name: concurrent task completions must not
        # race on a shared tmp path (observed failure, fixed 2026-12-10).
        with self._save_lock:
            tmp = "%s.%s.tmp" % (self.checkpoint_file, uuid.uuid4().hex[:8])
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump([t.to_dict() for t in self.tasks.values()], fh, indent=2)
            os.replace(tmp, self.checkpoint_file)

    def submit(self, argv, **kw):
        t = Task(argv, **kw)
        self.tasks[t.id] = t
        self._save()
        return t

    def cancel(self):
        self._cancel.set()

    def _run_one(self, task):
        while True:
            if self._cancel.is_set():
                task.status = "CANCELLED"; task.ended_at = time.time(); break
            task.status = "RUNNING"
            task.started_at = task.started_at or time.time()
            task.attempts += 1
            try:
                p = subprocess.run(task.argv, capture_output=True, text=True,
                                   timeout=task.timeout)
                task.exit_code = p.returncode
                task.stdout_tail = (p.stdout or "")[-2000:]
                task.stderr_tail = (p.stderr or "")[-2000:]
                if p.returncode == 0:
                    task.status = "SUCCEEDED"; task.ended_at = time.time(); break
                task.error = "exit code %d" % p.returncode
            except subprocess.TimeoutExpired:
                task.exit_code = None
                task.error = "timeout after %ss" % task.timeout
                task.status = "TIMED_OUT"; task.ended_at = time.time(); break
            except OSError as e:
                task.exit_code = None
                task.error = str(e)
                task.status = "FAILED"; task.ended_at = time.time(); break
            if task.attempts <= task.retries:
                time.sleep(task.backoff * (2 ** (task.attempts - 1)))
                continue
            task.status = "FAILED"; task.ended_at = time.time(); break
        self.log.info("task finished", extra={"event": {
            "task": task.id, "name": task.name, "status": task.status,
            "exit_code": task.exit_code, "attempts": task.attempts}})
        self._save()
        return task

    def run_all(self):
        pending = [t for t in self.tasks.values()
                   if t.status in ("QUEUED", "INTERRUPTED")]
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            list(ex.map(self._run_one, pending))
        return self.summary()

    def summary(self):
        counts = {}
        for t in self.tasks.values():
            counts[t.status] = counts.get(t.status, 0) + 1
        return {"total": len(self.tasks), "by_status": counts,
                "tasks": [t.to_dict() for t in self.tasks.values()]}

def run_checked(argv, timeout=300):
    """Run one command and raise TaskError unless exit code is 0.
    Returns (stdout, stderr). This is the anti-'spawned therefore succeeded'
    helper used by scripts and adapters."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise TaskError("timeout after %ss: %s" % (timeout, argv[0]))
    except OSError as e:
        raise TaskError("cannot execute %s: %s" % (argv[0], e))
    if p.returncode != 0:
        raise TaskError("%s exited %d" % (argv[0], p.returncode),
                        exit_code=p.returncode)
    return p.stdout or "", p.stderr or ""
