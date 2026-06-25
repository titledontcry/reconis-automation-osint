import asyncio
import contextvars
from rich.console import Console

_console = Console()
_current_scan: contextvars.ContextVar[str | None] = contextvars.ContextVar("current_scan", default=None)
_queues: dict[str, asyncio.Queue] = {}


def set_scan_context(scan_id: str):
    _current_scan.set(scan_id)


def register_queue(scan_id: str) -> asyncio.Queue:
    q: asyncio.Queue = asyncio.Queue(maxsize=500)
    _queues[scan_id] = q
    return q


def unregister_queue(scan_id: str):
    _queues.pop(scan_id, None)


def _enqueue(level: str, msg: str):
    scan_id = _current_scan.get()
    if scan_id and scan_id in _queues:
        try:
            _queues[scan_id].put_nowait({"type": "log", "level": level, "msg": msg})
        except asyncio.QueueFull:
            pass


def info(msg: str):
    _console.print(f"[bold blue][*][/bold blue] {msg}")
    _enqueue("info", msg)


def success(msg: str):
    _console.print(f"[bold green][+][/bold green] {msg}")
    _enqueue("success", msg)


def warning(msg: str):
    _console.print(f"[bold yellow][!][/bold yellow] {msg}")
    _enqueue("warning", msg)


def error(msg: str):
    _console.print(f"[bold red][-][/bold red] {msg}")
    _enqueue("error", msg)
