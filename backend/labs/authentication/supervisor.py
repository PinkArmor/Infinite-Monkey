"""Start and stop the six comparison runtimes."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from labs.authentication.gateway import RUNTIMES

_ROOT = Path(__file__).parent
_TOOLS = Path(__file__).parents[3] / ".tools"


class RuntimeSupervisor:
    def __init__(self) -> None:
        self._processes: list[subprocess.Popen] = []
        self._logs: list[object] = []
        self._listeners: list[int] = []

    def start(self) -> None:
        backend = Path(__file__).parents[2]
        log_dir = _ROOT / "runtimes" / "logs"
        log_dir.mkdir(exist_ok=True)
        _stop_stale_listeners()
        for runtime, command, cwd in _commands(backend):
            log = (log_dir / f"{runtime}.log").open("w", encoding="utf-8")
            self._logs.append(log)
            self._processes.append(
                subprocess.Popen(
                    command,
                    cwd=str(cwd),
                    env=_env(runtime, command),
                    stdout=log,
                    stderr=subprocess.STDOUT,
                )
            )
        deadline = time.time() + 90
        pending = set(RUNTIMES)
        while pending and time.time() < deadline:
            for runtime in list(pending):
                if _healthy(RUNTIMES[runtime]):
                    pending.remove(runtime)
            if pending:
                time.sleep(0.4)
        if pending:
            self._listeners = [
                pid
                for pid in (_listener(port) for port in RUNTIMES.values())
                if pid is not None
            ]
            details = []
            for name in sorted(pending):
                log = log_dir / f"{name}.log"
                tail = ""
                if log.is_file():
                    tail = log.read_text(encoding="utf-8", errors="replace")[-500:]
                details.append(f"{name}: {tail.strip()}")
            self.stop()
            raise RuntimeError(
                "comparison runtime did not start: " + " | ".join(details)
            )
        for port in RUNTIMES.values():
            _reset(port)
        self._listeners = [
            pid
            for pid in (_listener(port) for port in RUNTIMES.values())
            if pid is not None
        ]

    def stop(self) -> None:
        for pid in self._listeners:
            subprocess.run(
                ["taskkill", "/F", "/PID", str(pid)],
                capture_output=True,
                check=False,
            )
        self._listeners.clear()
        for process in self._processes:
            if process.poll() is None:
                process.terminate()
        for process in self._processes:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        self._processes.clear()
        for log in self._logs:
            log.close()
        self._logs.clear()


def _commands(backend: Path) -> list[tuple[str, list[str], Path]]:
    del backend
    php = _TOOLS / "php" / "php.exe"
    ruby = next(_TOOLS.glob("ruby/**/bin/ruby.exe"))
    dotnet = _TOOLS / "dotnet" / "dotnet.exe"
    go_dir = _ROOT / "runtimes" / "go"
    java_dir = _ROOT / "runtimes" / "java"
    _build_go(go_dir)
    java_cp = _compile_java(java_dir)
    return [
        (
            "php",
            [str(php), "-S", "127.0.0.1:9112", "router.php"],
            _ROOT / "runtimes" / "php",
        ),
        ("node", ["node", "server.js"], _ROOT / "runtimes" / "node"),
        ("java", ["java", "-cp", java_cp, "AuthLab"], java_dir),
        ("go", [str(go_dir / "authlab.exe")], go_dir),
        (
            "dotnet",
            [str(dotnet), "run", "--project", "Lab.csproj", "--no-launch-profile"],
            _ROOT / "runtimes" / "dotnet",
        ),
        ("ruby", [str(ruby), "server.rb"], _ROOT / "runtimes" / "ruby"),
    ]


def _stop_stale_listeners() -> None:
    for port in RUNTIMES.values():
        pid = _listener(port)
        if pid is None:
            continue
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(pid)],
            capture_output=True,
            check=False,
        )


def _compile_java(java_dir: Path) -> str:
    jars = sorted((java_dir / "lib").glob("*.jar"))
    classpath = os.pathsep.join([str(path) for path in jars] + [str(java_dir)])
    subprocess.run(
        ["javac", "-encoding", "UTF-8", "-cp", classpath, "AuthLab.java"],
        cwd=str(java_dir),
        check=True,
        capture_output=True,
        text=True,
    )
    return classpath


def _wsl_path(path: Path) -> str:
    result = subprocess.run(
        ["wsl", "-d", "Ubuntu", "-e", "wslpath", "-a", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def _build_go(go_dir: Path) -> None:
    binary = go_dir / "authlab.exe"
    sources = [go_dir / "go.mod", go_dir / "main.go"]
    current = binary.is_file() and all(
        path.is_file() and binary.stat().st_mtime_ns >= path.stat().st_mtime_ns
        for path in sources
    )
    if current:
        return
    native_go = shutil.which("go")
    if native_go:
        subprocess.run(
            [native_go, "build", "-o", str(binary), "."],
            cwd=str(go_dir),
            check=True,
            capture_output=True,
            text=True,
        )
        return
    try:
        subprocess.run(
            [
                "wsl",
                "-d",
                "Ubuntu",
                "--cd",
                _wsl_path(go_dir),
                "-e",
                "env",
                "GOOS=windows",
                "GOARCH=amd64",
                "go",
                "build",
                "-o",
                "authlab.exe",
                ".",
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(
            "Go runtime is missing or stale and no native Go toolchain is "
            "available to rebuild authlab.exe"
        ) from exc


def _env(runtime: str, command: list[str]) -> dict[str, str]:
    env = os.environ.copy()
    if runtime == "dotnet":
        env["DOTNET_ROOT"] = str(Path(command[0]).parent)
        env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
        env["DOTNET_NOLOGO"] = "1"
    if runtime == "ruby":
        env["PATH"] = str(Path(command[0]).parent) + os.pathsep + env.get("PATH", "")
    return env


def _reset(port: int) -> None:
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/lab/reset",
        data=b"",
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.read() != b"ok":
            raise RuntimeError(f"runtime on {port} did not reset")


def _listener(port: int) -> int | None:
    result = subprocess.run(
        ["netstat", "-ano", "-p", "tcp"],
        capture_output=True,
        text=True,
        check=False,
    )
    needle = f"127.0.0.1:{port}"
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[1] != needle or parts[3] != "LISTENING":
            continue
        if parts[-1].isdigit():
            return int(parts[-1])
    return None


def _healthy(port: int) -> bool:
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/lab/health", timeout=1
        ) as response:
            return response.status == 200 and response.read() == b"ok"
    except OSError:
        return False
