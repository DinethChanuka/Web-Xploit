"""
Streams every stdout/stderr write (plus Rich console output) into a
thread-safe Pub/Sub subscriber queue system for SSE streaming.
Supports parallel worker slots via thread-local routing so 2-3 concurrent
attacks stream into separate vertical terminal panes cleanly.
"""
import io
import queue
import re
import sys
import threading
import traceback
from typing import Any, Callable, List, Optional

# ------------------------------------------------------------------ cleaners
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
RICH_RE = re.compile(r"\[/?[a-zA-Z][a-zA-Z0-9 #]*(?:=[^\]]+)?\]")


def _clean(text: str) -> str:
    return RICH_RE.sub("", ANSI_RE.sub("", str(text)))


# ------------------------------------------------------------------- Pub/Sub Hub
_subscribers: List[queue.Queue] = []
_sub_lock = threading.Lock()

# Global legacy queue for fallback
output_queue: "queue.Queue[dict]" = queue.Queue(maxsize=10000)

# Thread-local worker context for slot routing
_tls = threading.local()
_stream_lock = threading.Lock()
_active_threads = 0
_orig_stdout = None
_orig_stderr = None


def _current_slot(slot: Optional[int]) -> Optional[int]:
    return getattr(_tls, "slot", None) if slot is None else slot


def _current_task_id(task_id: Optional[str]) -> Optional[str]:
    return getattr(_tls, "task_id", None) if task_id is None else task_id


def register_subscriber() -> queue.Queue:
    """Create and register a private queue for an SSE client."""
    q: queue.Queue = queue.Queue(maxsize=1000)
    with _sub_lock:
        _subscribers.append(q)
    return q


def unregister_subscriber(q: queue.Queue) -> None:
    """Safely unregister an SSE client queue."""
    with _sub_lock:
        if q in _subscribers:
            _subscribers.remove(q)


def _broadcast(item: dict) -> None:
    """Broadcast an event to all connected SSE clients."""
    with _sub_lock:
        for q in list(_subscribers):
            try:
                q.put_nowait(item)
            except queue.Full:
                pass

    try:
        output_queue.put_nowait(item)
    except queue.Full:
        pass


def emit(
    line: str | None,
    level: str = "info",
    slot: Optional[int] = None,
    task_id: Optional[str] = None,
) -> None:
    """Push one line to the browser stream (never blocks)."""
    if line is None:
        return
    cleaned = _clean(line)
    if not cleaned.strip():
        return
    _broadcast({
        "type": "log",
        "line": cleaned,
        "level": level,
        "slot": _current_slot(slot),
        "task_id": _current_task_id(task_id),
    })


def emit_end(slot: Optional[int] = None, task_id: Optional[str] = None) -> None:
    """Send the 'run finished' marker so the client re-enables its buttons/slot."""
    _broadcast({
        "type": "end",
        "line": "__END__",
        "level": "end",
        "slot": _current_slot(slot),
        "task_id": _current_task_id(task_id),
    })


def push_result(
    kind: str,
    data: Any,
    slot: Optional[int] = None,
    task_id: Optional[str] = None,
) -> None:
    """Send a structured result the JS layer will render specially."""
    _broadcast({
        "type": "result",
        "kind": kind,
        "data": data,
        "slot": _current_slot(slot),
        "task_id": _current_task_id(task_id),
    })


# -------------------------------------------------------------- stream shim
class WebStream(io.TextIOBase):
    """Thread-aware stream shim that routes runner threads into SSE slots."""

    def __init__(self, level: str = "info", passthrough: Any = None):
        super().__init__()
        self.level = level
        self._passthrough = passthrough

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return False

    def seekable(self) -> bool:
        return False

    def isatty(self) -> bool:
        return False

    def write(self, data: str) -> int:  # type: ignore[override]
        if not isinstance(data, str):
            data = str(data)
        if not getattr(_tls, "active", False):
            target = self._passthrough or sys.__stdout__
            if target is not None and target is not self:
                return target.write(data)
            return len(data)

        buf = getattr(_tls, "buf", "") + data
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            emit(line, self.level)
        _tls.buf = buf
        return len(data)

    def flush(self) -> None:
        if not getattr(_tls, "active", False):
            target = self._passthrough or sys.__stdout__
            if target is not None and target is not self and hasattr(target, "flush"):
                target.flush()
            return
        buf = getattr(_tls, "buf", "")
        if buf:
            emit(buf, self.level)
            _tls.buf = ""


# -------------------------------------------------------- Rich integration
def attach_rich() -> None:
    """Redirect Rich's console output to the thread-aware web stream."""
    try:
        from Design.colors_cli import console  # type: ignore
        console.file = WebStream("info", passthrough=sys.__stdout__)
    except Exception:
        pass


# ------------------------------------------------------------ thread runner
def run_in_thread(
    fn: Callable[..., Any],
    *args: Any,
    kind: str = "task",
    slot: Optional[int] = None,
    task_id: Optional[str] = None,
    **kwargs: Any,
) -> threading.Thread:
    """
    Run `fn(*args, **kwargs)` in a daemon thread while routing its stdout/stderr
    into the browser SSE stream tagged with `slot` and `task_id`.
    """

    def _target() -> None:
        global _active_threads, _orig_stdout, _orig_stderr
        with _stream_lock:
            if _active_threads == 0:
                _orig_stdout, _orig_stderr = sys.stdout, sys.stderr
                sys.stdout = WebStream("info", passthrough=_orig_stdout)   # type: ignore[assignment]
                sys.stderr = WebStream("error", passthrough=_orig_stderr)  # type: ignore[assignment]
            _active_threads += 1

        _tls.active = True
        _tls.slot = slot
        _tls.task_id = task_id
        _tls.buf = ""

        try:
            result = fn(*args, **kwargs)
            if result is not None and kind == "attack":
                emit(f"[{kind}] completed", "success", slot=slot, task_id=task_id)
        except Exception as exc:
            emit(f"[{kind}] {type(exc).__name__}: {exc}", "error", slot=slot, task_id=task_id)
            emit(traceback.format_exc(), "error", slot=slot, task_id=task_id)
        finally:
            if getattr(_tls, "buf", ""):
                emit(_tls.buf, "info", slot=slot, task_id=task_id)
                _tls.buf = ""
            emit_end(slot=slot, task_id=task_id)
            _tls.active = False
            _tls.slot = None
            _tls.task_id = None
            with _stream_lock:
                _active_threads = max(0, _active_threads - 1)
                if _active_threads == 0 and _orig_stdout is not None:
                    sys.stdout, sys.stderr = _orig_stdout, _orig_stderr
                    _orig_stdout, _orig_stderr = None, None

    name_suffix = f"-slot{slot}" if slot is not None else ""
    t = threading.Thread(target=_target, daemon=True, name=f"web-{kind}{name_suffix}")
    t.start()
    return t
