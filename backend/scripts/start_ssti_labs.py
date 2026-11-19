"""Start the five SSTI labs on 127.0.0.1:9002 without Docker.

Jinja2 runs in this Python process. Twig and Smarty run in portable PHP.
FreeMarker runs on the installed JDK. ERB runs in portable Ruby.
"""

from __future__ import annotations

import atexit
import os
import socket
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
REPO = BACKEND.parent
TOOLS = REPO / ".tools" / "ssti-runtimes"
PHP_DIR = TOOLS / "php"
PHP_URL = (
    "https://windows.php.net/downloads/releases/latest/"
    "php-8.3-nts-Win32-vs16-x64-latest.zip"
)
RUBY_URL = (
    "https://github.com/oneclick/rubyinstaller2/releases/download/"
    "RubyInstaller-4.0.9-1/rubyinstaller-4.0.9-1-x64.7z"
)
SEVEN_ZIP_URL = "https://www.7-zip.org/a/7zr.exe"
JAVA_HOME = Path(r"C:\Program Files\Java\jdk-24")
MVNW = REPO / "burp-extension" / "mvnw.cmd"
LAB = BACKEND / "labs" / "ssti"
JAR = LAB / "java" / "target" / "freemarker-lab.jar"
CHILDREN: list[subprocess.Popen[bytes]] = []


def _download(url: str, dest: Path) -> None:
    if dest.exists() and dest.stat().st_size > 0:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {dest.name}")
    urllib.request.urlretrieve(url, dest)


def _listening(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _ensure_php() -> Path:
    php = PHP_DIR / "php.exe"
    if not php.exists():
        archive = TOOLS / "php.zip"
        _download(PHP_URL, archive)
        print("Extracting PHP")
        PHP_DIR.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(archive) as packed:
            packed.extractall(PHP_DIR)
    ini = PHP_DIR / "php.ini"
    if not ini.exists():
        ext = str(PHP_DIR / "ext").replace("\\", "/")
        ini.write_text(
            "\n".join(
                [
                    f'extension_dir = "{ext}"',
                    "extension=curl",
                    "extension=fileinfo",
                    "extension=mbstring",
                    "extension=openssl",
                    "extension=zip",
                    "memory_limit=-1",
                    "",
                ]
            ),
            encoding="utf-8",
        )
    text = ini.read_text(encoding="utf-8")
    if "extension=zip" not in text:
        ini.write_text(text + "extension=zip\n", encoding="utf-8")
    return php


def _ensure_ruby() -> Path:
    found = list(TOOLS.glob("ruby-extract/**/bin/ruby.exe"))
    if found:
        return found[0]
    archive = TOOLS / "ruby.7z"
    extractor = TOOLS / "7zr.exe"
    _download(SEVEN_ZIP_URL, extractor)
    _download(RUBY_URL, archive)
    print("Extracting Ruby")
    target = TOOLS / "ruby-extract"
    target.mkdir(parents=True, exist_ok=True)
    subprocess.check_call(
        [str(extractor), "x", str(archive), f"-o{target}", "-y"],
        cwd=TOOLS,
    )
    found = list(target.glob("**/bin/ruby.exe"))
    if not found:
        raise RuntimeError("Ruby extracted, but ruby.exe was not found.")
    return found[0]


def _ensure_vendor(php: Path) -> None:
    vendor = LAB / "php" / "vendor" / "autoload.php"
    if vendor.exists():
        return
    phar = TOOLS / "composer.phar"
    _download("https://getcomposer.org/download/latest-stable/composer.phar", phar)
    print("Installing Twig and Smarty")
    subprocess.check_call(
        [
            str(php),
            str(phar),
            "install",
            "--no-dev",
            "--no-interaction",
            "--working-dir",
            str(LAB / "php"),
        ]
    )


def _ensure_jar() -> None:
    if JAR.exists():
        return
    if not MVNW.exists() or not JAVA_HOME.exists():
        raise RuntimeError("JDK 24 or the Maven wrapper is missing.")
    print("Building the FreeMarker lab")
    env = os.environ.copy()
    env["JAVA_HOME"] = str(JAVA_HOME)
    subprocess.check_call(
        [
            str(MVNW),
            "-f",
            str(LAB / "java" / "pom.xml"),
            f"-Dmaven.repo.local={REPO / '.tools' / 'm2'}",
            "-DskipTests",
            "package",
            "-q",
        ],
        env=env,
        cwd=LAB / "java",
    )


def _spawn(command: list[str], cwd: Path, log_name: str) -> subprocess.Popen[bytes]:
    logs = TOOLS / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    handle = (logs / log_name).open("wb")
    proc = subprocess.Popen(command, cwd=cwd, stdout=handle, stderr=subprocess.STDOUT)
    CHILDREN.append(proc)
    return proc


def _stop() -> None:
    for proc in CHILDREN:
        if proc.poll() is None:
            proc.terminate()


def _wait(port: int, proc: subprocess.Popen[bytes], log_name: str) -> bool:
    log = TOOLS / "logs" / log_name
    for _ in range(40):
        if proc.poll() is not None:
            text = log.read_text(encoding="utf-8", errors="replace")
            print(text[-2000:])
            return False
        if _listening(port):
            return True
        time.sleep(0.25)
    print(f"Nothing accepted connections on port {port}.")
    return False


def main() -> int:
    for port in (9002, 9012, 9013, 9014):
        if _listening(port):
            print(f"Port {port} is in use. Stop the old lab, then start again.")
            return 1
    php = _ensure_php()
    ruby = _ensure_ruby()
    _ensure_vendor(php)
    _ensure_jar()
    atexit.register(_stop)
    php_proc = _spawn(
        [
            str(php),
            "-S",
            "127.0.0.1:9012",
            "-t",
            "public",
            "public/index.php",
        ],
        LAB / "php",
        "php.log",
    )
    java_proc = _spawn(
        [str(JAVA_HOME / "bin" / "java.exe"), "-jar", str(JAR)],
        LAB / "java",
        "freemarker.log",
    )
    ruby_proc = _spawn(
        [str(ruby), str(LAB / "ruby" / "erb_lab.rb")],
        LAB / "ruby",
        "erb.log",
    )
    if not (
        _wait(9012, php_proc, "php.log")
        and _wait(9013, java_proc, "freemarker.log")
        and _wait(9014, ruby_proc, "erb.log")
    ):
        return 1
    env = os.environ.copy()
    env["PYTHONPATH"] = str(BACKEND / "app" / "services")
    env["TWIG_UPSTREAM"] = "http://127.0.0.1:9012/ssti/twig"
    env["SMARTY_UPSTREAM"] = "http://127.0.0.1:9012/ssti/smarty"
    env["FREEMARKER_UPSTREAM"] = "http://127.0.0.1:9013/ssti/freemarker"
    env["ERB_UPSTREAM"] = "http://127.0.0.1:9014/ssti/erb"
    python = REPO / ".venv" / "Scripts" / "python.exe"
    print("SSTI labs are on http://127.0.0.1:9002")
    return subprocess.call(
        [
            str(python),
            "-m",
            "uvicorn",
            "main:app",
            "--host",
            "127.0.0.1",
            "--port",
            "9002",
            "--no-server-header",
            "--app-dir",
            str(LAB / "gateway"),
        ],
        env=env,
        cwd=LAB / "gateway",
    )


if __name__ == "__main__":
    sys.exit(main())
