#!/usr/bin/env python3
"""Minimal encrypted bundle runner with silent log redirection and heartbeats."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import time

PBKDF2_ITERATIONS = 200_000
OPENSSL_MAGIC = b"Salted__"
DIAG_TAIL_BYTES = 400 * 1024


def _require_key() -> str:
    key = os.environ.get("VAULT_KEY", "").strip()
    if not key:
        raise RuntimeError("VAULT_KEY is not set")
    return key


def _find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    if sys.platform == "win32":
        candidate = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
        if candidate.is_file():
            return str(candidate)
    return None


def _decrypt_bytes(ciphertext: bytes, key: str) -> bytes:
    openssl = _find_openssl()
    if openssl:
        env = {**os.environ, "VAULT_KEY": key}
        proc = subprocess.run(
            [
                openssl,
                "enc",
                "-d",
                "-aes-256-cbc",
                "-pbkdf2",
                "-iter",
                str(PBKDF2_ITERATIONS),
                "-pass",
                "env:VAULT_KEY",
            ],
            input=ciphertext,
            env=env,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError("bundle decryption failed")
        return proc.stdout

    from cryptography.hazmat.primitives import padding  # noqa: PLC0415
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: PLC0415

    if len(ciphertext) < 16 or ciphertext[:8] != OPENSSL_MAGIC:
        raise RuntimeError("invalid encrypted header")
    salt = ciphertext[8:16]
    dk = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=48)
    dec = Cipher(algorithms.AES(dk[:32]), modes.CBC(dk[32:48])).decryptor()
    padded = dec.update(ciphertext[16:]) + dec.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _encrypt_bytes(plaintext: bytes, key: str) -> bytes:
    openssl = _find_openssl()
    if openssl:
        env = {**os.environ, "VAULT_KEY": key}
        proc = subprocess.run(
            [
                openssl,
                "enc",
                "-aes-256-cbc",
                "-pbkdf2",
                "-iter",
                str(PBKDF2_ITERATIONS),
                "-pass",
                "env:VAULT_KEY",
            ],
            input=plaintext,
            env=env,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError("diagnostic encryption failed")
        return proc.stdout

    from cryptography.hazmat.primitives import padding  # noqa: PLC0415
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: PLC0415

    salt = secrets.token_bytes(8)
    dk = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=48)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(dk[:32]), modes.CBC(dk[32:48])).encryptor()
    return OPENSSL_MAGIC + salt + enc.update(padded) + enc.finalize()


def _decompress_zstd(data: bytes) -> bytes:
    zstd_bin = shutil.which("zstd")
    if zstd_bin:
        proc = subprocess.run([zstd_bin, "-dc"], input=data, capture_output=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError("zstd decompression failed")
        return proc.stdout

    try:
        import zstandard  # noqa: PLC0415
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "zstandard"], check=True)
        import zstandard  # noqa: PLC0415

    dctx = zstandard.ZstdDecompressor()
    with dctx.stream_reader(io.BytesIO(data)) as reader:
        return reader.read()


def _safe_extract_tar(tar_bytes: bytes, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        members = tf.getmembers()
        for m in members:
            if m.name.startswith("/") or ".." in Path(m.name).parts:
                raise RuntimeError(f"unsafe archive member path: {m.name}")
            target = (dest_resolved / m.name).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise RuntimeError(f"archive path escapes destination: {m.name}")
        if hasattr(tarfile, "data_filter"):
            tf.extractall(dest_resolved, filter="data")
        else:
            tf.extractall(dest_resolved)
        if os.name != "nt":
            for m in members:
                if m.isfile() and (m.mode & 0o100):
                    p = dest_resolved / m.name
                    p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def unpack_bundle(bundle_path: Path, dest_dir: Path, key: str) -> None:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    tar_zst = _decrypt_bytes(bundle_path.read_bytes(), key)
    tar_raw = _decompress_zstd(tar_zst)
    _safe_extract_tar(tar_raw, dest_dir)


def _free_gb(path: Path) -> int:
    probe = path if path.exists() else Path.cwd()
    return shutil.disk_usage(probe).free // (1024 ** 3)


def _write_encrypted_diag(log_path: Path, diag_path: Path, key: str) -> None:
    if not log_path.is_file():
        return
    size = log_path.stat().st_size
    with log_path.open("rb") as fh:
        if size > DIAG_TAIL_BYTES:
            fh.seek(size - DIAG_TAIL_BYTES)
        tail = fh.read(DIAG_TAIL_BYTES)
    diag_path.parent.mkdir(parents=True, exist_ok=True)
    diag_path.write_bytes(_encrypt_bytes(tail, key))


def run_silent_with_heartbeat(
    cmd: list[str],
    *,
    step: str,
    log_path: Path,
    diag_path: Path | None,
    key: str,
    heartbeat_sec: float = 30.0,
    cwd: Path | None = None,
) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    t0 = time.monotonic()
    last_hb = t0
    print(f"[hb] step={step} state=start free_gb={_free_gb(log_path.parent)}", flush=True)
    with log_path.open("ab") as log_fh:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
        )
        while True:
            rc = proc.poll()
            now = time.monotonic()
            if rc is not None:
                break
            if now - last_hb >= heartbeat_sec:
                elapsed = int(now - t0)
                log_kb = log_path.stat().st_size // 1024 if log_path.is_file() else 0
                print(
                    f"[hb] step={step} elapsed={elapsed}s free_gb={_free_gb(log_path.parent)} log_kb={log_kb}",
                    flush=True,
                )
                last_hb = now
            time.sleep(min(1.0, max(0.05, heartbeat_sec / 10.0)))

    elapsed_total = int(time.monotonic() - t0)
    if rc != 0:
        if diag_path is not None:
            _write_encrypted_diag(log_path, diag_path, key)
        print(f"[err] step={step} rc={rc} elapsed={elapsed_total}s", flush=True)
        return rc

    print(f"[hb] step={step} state=done elapsed={elapsed_total}s", flush=True)
    return 0


def _write_github_output(name: str, value: str) -> None:
    out_file = os.environ.get("GITHUB_OUTPUT", "").strip()
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_unp = sub.add_parser("unpack")
    p_unp.add_argument("--bundle", default="data/bundle.enc", type=Path)
    p_unp.add_argument("--dest", required=True, type=Path)

    p_exec = sub.add_parser("exec-silent")
    p_exec.add_argument("--step", default="task")
    p_exec.add_argument("--log", required=True, type=Path)
    p_exec.add_argument("--diag", type=Path, default=None)
    p_exec.add_argument("--heartbeat-sec", type=float, default=30.0)
    p_exec.add_argument("command", nargs=argparse.REMAINDER)

    p_tp = sub.add_parser("tc-probe")
    p_tp.add_argument("--bundle", default="data/bundle.enc", type=Path)
    p_tp.add_argument("--target", required=True)
    p_tp.add_argument("--arch", required=True)
    p_tp.add_argument("--diag", required=True, type=Path)

    p_tc = sub.add_parser("tc")
    p_tc.add_argument("--bundle", default="data/bundle.enc", type=Path)
    p_tc.add_argument("--target", required=True)
    p_tc.add_argument("--arch", required=True)
    p_tc.add_argument("--out", type=Path, default=None)
    p_tc.add_argument("--diag", required=True, type=Path)

    p_pr = sub.add_parser("prep")
    p_pr.add_argument("--stage", required=True)
    p_pr.add_argument("--target", required=True)
    p_pr.add_argument("--arch", required=True)
    p_pr.add_argument("--enable-licensing", required=True)
    p_pr.add_argument("--fast-link", default="false")
    p_pr.add_argument("--cold-build", default="false")
    p_pr.add_argument("--tc-key", default="")
    p_pr.add_argument("--work", default="/mnt/work", type=Path)
    p_pr.add_argument("--log", default="/mnt/work/build.log", type=Path)
    p_pr.add_argument("--diag", required=True, type=Path)

    p_st = sub.add_parser("stage")
    p_st.add_argument("--stage", required=True)
    p_st.add_argument("--first", required=True)
    p_st.add_argument("--target", required=True)
    p_st.add_argument("--arch", required=True)
    p_st.add_argument("--enable-licensing", required=True)
    p_st.add_argument("--fast-link", default="false")
    p_st.add_argument("--cold-build", default="false")
    p_st.add_argument("--work", default="/mnt/work", type=Path)
    p_st.add_argument("--log", default="/mnt/work/build.log", type=Path)
    p_st.add_argument("--diag", required=True, type=Path)

    p_pkg = sub.add_parser("pkg")
    p_pkg.add_argument("--target", required=True)
    p_pkg.add_argument("--arch", required=True)
    p_pkg.add_argument("--work", default="/mnt/work", type=Path)
    p_pkg.add_argument("--out", required=True, type=Path)
    p_pkg.add_argument("--log", default="/mnt/work/build.log", type=Path)
    p_pkg.add_argument("--diag", required=True, type=Path)

    p_prn = sub.add_parser("prune")
    p_prn.add_argument("--bundle", default="data/bundle.enc", type=Path)
    p_prn.add_argument("--work", default="/mnt/work", type=Path)
    p_prn.add_argument("--log", default="/mnt/work/build.log", type=Path)

    ns = ap.parse_args(argv)
    key = _require_key()

    if ns.cmd == "unpack":
        unpack_bundle(ns.bundle, ns.dest, key)
        return 0

    if ns.cmd == "exec-silent":
        cmd_list = list(ns.command)
        if cmd_list and cmd_list[0] == "--":
            cmd_list = cmd_list[1:]
        if not cmd_list:
            raise RuntimeError("exec-silent requires a command after --")
        return run_silent_with_heartbeat(
            cmd_list,
            step=ns.step,
            log_path=ns.log,
            diag_path=ns.diag,
            key=key,
            heartbeat_sec=ns.heartbeat_sec,
        )

    if ns.cmd == "tc-probe":
        tmp_base = Path(os.environ.get("RUNNER_TEMP") or Path.cwd())
        repo_dir = tmp_base / f"vrepo-tp-{os.getpid()}"
        log_path = tmp_base / f"tc-probe-{os.getpid()}.log"
        state_path = tmp_base / f"tc-probe-state-{os.getpid()}.json"
        try:
            unpack_bundle(ns.bundle, repo_dir, key)
            entry = repo_dir / "_vault_runner.py"
            rc = run_silent_with_heartbeat(
                [
                    sys.executable,
                    str(entry),
                    "tc-probe",
                    "--target",
                    ns.target,
                    "--arch",
                    ns.arch,
                    "--state",
                    str(state_path),
                ],
                step="tc-probe",
                log_path=log_path,
                diag_path=ns.diag,
                key=key,
            )
            if rc == 0 and state_path.is_file():
                tc_data = json.loads(state_path.read_text(encoding="utf-8"))
                tc_key = str(tc_data.get("tc_key", "")).strip()
                if tc_key:
                    _write_github_output("tc_key", tc_key)
            return rc
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)
            log_path.unlink(missing_ok=True)
            state_path.unlink(missing_ok=True)

    if ns.cmd == "tc":
        tmp_base = Path(os.environ.get("RUNNER_TEMP") or Path.cwd())
        repo_dir = tmp_base / f"vrepo-{os.getpid()}"
        log_path = tmp_base / f"tc-{os.getpid()}.log"
        state_path = tmp_base / f"tc-state-{os.getpid()}.json"
        try:
            unpack_bundle(ns.bundle, repo_dir, key)
            entry = repo_dir / "_vault_runner.py"
            cmd_tc = [
                sys.executable,
                str(entry),
                "tc",
                "--target",
                ns.target,
                "--arch",
                ns.arch,
                "--state",
                str(state_path),
            ]
            if ns.out is not None:
                cmd_tc.extend(["--out", str(ns.out.resolve())])
            rc = run_silent_with_heartbeat(
                cmd_tc,
                step="tc",
                log_path=log_path,
                diag_path=ns.diag,
                key=key,
            )
            if rc == 0 and state_path.is_file():
                tc_data = json.loads(state_path.read_text(encoding="utf-8"))
                tc_key = str(tc_data.get("tc_key", "")).strip()
                if tc_key:
                    _write_github_output("tc_key", tc_key)
            return rc
        finally:
            shutil.rmtree(repo_dir, ignore_errors=True)
            log_path.unlink(missing_ok=True)
            state_path.unlink(missing_ok=True)

    if ns.cmd == "prep":
        entry = ns.work / "repo" / "_vault_runner.py"
        return run_silent_with_heartbeat(
            [
                sys.executable,
                str(entry),
                "prep",
                "--stage",
                ns.stage,
                "--target",
                ns.target,
                "--arch",
                ns.arch,
                "--enable-licensing",
                ns.enable_licensing,
                "--fast-link",
                ns.fast_link,
                "--cold-build",
                ns.cold_build,
                "--tc-key",
                ns.tc_key,
                "--work",
                str(ns.work),
            ],
            step=f"{ns.stage}-prep",
            log_path=ns.log,
            diag_path=ns.diag,
            key=key,
        )

    if ns.cmd == "stage":
        entry = ns.work / "repo" / "_vault_runner.py"
        state_path = ns.work / ".stage-state.json"
        state_path.unlink(missing_ok=True)
        rc = run_silent_with_heartbeat(
            [
                sys.executable,
                str(entry),
                "stage",
                "--stage",
                ns.stage,
                "--first",
                ns.first,
                "--target",
                ns.target,
                "--arch",
                ns.arch,
                "--enable-licensing",
                ns.enable_licensing,
                "--fast-link",
                ns.fast_link,
                "--cold-build",
                ns.cold_build,
                "--work",
                str(ns.work),
            ],
            step=ns.stage,
            log_path=ns.log,
            diag_path=ns.diag,
            key=key,
        )
        if rc != 0:
            return rc
        finished = False
        if state_path.is_file():
            data = json.loads(state_path.read_text(encoding="utf-8"))
            finished = bool(data.get("finished"))
        _write_github_output("finished", "true" if finished else "false")
        return 0

    if ns.cmd == "pkg":
        entry = ns.work / "repo" / "_vault_runner.py"
        return run_silent_with_heartbeat(
            [
                sys.executable,
                str(entry),
                "pkg",
                "--target",
                ns.target,
                "--arch",
                ns.arch,
                "--work",
                str(ns.work),
                "--out",
                str(ns.out.resolve()),
            ],
            step="pkg",
            log_path=ns.log,
            diag_path=ns.diag,
            key=key,
        )

    if ns.cmd == "prune":
        entry = ns.work / "repo" / "_vault_runner.py"
        if not entry.is_file():
            unpack_bundle(ns.bundle, ns.work / "repo", key)
        return run_silent_with_heartbeat(
            [
                sys.executable,
                str(entry),
                "prune",
                "--current-complete",
            ],
            step="prune",
            log_path=ns.log,
            diag_path=None,
            key=key,
        )

    return 2


if __name__ == "__main__":
    sys.exit(main())
