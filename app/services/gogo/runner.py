"""Run gogo as an async subprocess.

gogo 输出说明（nightly 版）：
  -o jl        → stdout 输出 jsonlines（每个开放端口一行 JSON）
  stderr       → 进度日志（[*] 开头）
策略：stdout → output_file，stderr → log_file
"""
import asyncio
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.core.config import get_settings
from app.core.logging import get_logger

logger = get_logger(__name__)

# 常用端口：web / db / 远程管理 / 常见服务
DEFAULT_PORTS = "top2"


class GogoRunner:
    def __init__(self):
        self.settings = get_settings()

    def _build_args(
        self,
        target: str,
        flags_override: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        args = [
            str(self.settings.gogo_binary),
            "-i", target,
            "-o", "jl",          # jsonlines 输出到 stdout
        ]

        if flags_override:
            for key, val in flags_override.items():
                key_str = f"-{key}" if len(key) == 1 else f"--{key}"
                if val is True:
                    args.append(key_str)
                elif val is not False and val is not None:
                    args.extend([key_str, str(val)])
        else:
            # 智能选择扫描模式：
            # /16+ 用 -m ss (supersmart)，/24 以下用 -m s (smart)，单IP用默认
            import ipaddress
            try:
                net = ipaddress.ip_network(target, strict=False)
                if net.prefixlen <= 16:
                    args.extend(["-m", "ss"])
                elif net.prefixlen <= 24:
                    args.extend(["-m", "s"])
                # 单IP 或 /25+ 用默认模式（无 -m）
            except ValueError:
                pass  # 非 CIDR 格式用默认模式
            args.extend(["-p", DEFAULT_PORTS])

        return args

    async def run(
        self,
        target: str,
        output_file: Path,
        log_file: Path,
        cancel_event: asyncio.Event,
        flags_override: Optional[Dict[str, Any]] = None,
        timeout: Optional[int] = None,
    ) -> bool:
        """
        Run gogo for a single target.
        stdout (jsonlines) → output_file
        stderr (progress)  → log_file
        Returns True on success.
        """
        args = self._build_args(target, flags_override)
        effective_timeout = timeout or self.settings.GOGO_TIMEOUT_SECONDS

        logger.info("Starting gogo", target=target, cmd=" ".join(args))
        output_file.parent.mkdir(parents=True, exist_ok=True)
        log_file.parent.mkdir(parents=True, exist_ok=True)

        proc: Optional[asyncio.subprocess.Process] = None
        try:
            with open(log_file, "ab") as log_fh:
                proc = await asyncio.create_subprocess_exec(
                    *args,
                    stdout=asyncio.subprocess.PIPE,   # 捕获 jsonlines
                    stderr=log_fh,                    # 进度写入日志
                )

            async def _collect() -> bytes:
                stdout, _ = await proc.communicate()
                return stdout

            cancel_task = asyncio.create_task(cancel_event.wait())
            run_task = asyncio.create_task(_collect())

            done, pending = await asyncio.wait(
                [cancel_task, run_task],
                timeout=effective_timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )

            for t in pending:
                t.cancel()

            if cancel_event.is_set():
                logger.info("gogo scan cancelled", target=target)
                await _terminate_proc(proc)
                return False

            if not done:
                logger.warning("gogo scan timed out", target=target, timeout=effective_timeout)
                await _terminate_proc(proc)
                return False

            # 将 stdout 写入输出文件
            stdout_data = b""
            for t in done:
                try:
                    result = t.result()
                    if isinstance(result, bytes):
                        stdout_data = result
                except Exception:
                    pass

            if stdout_data:
                output_file.write_bytes(stdout_data)
                logger.info("gogo finished", target=target,
                            returncode=proc.returncode,
                            output_bytes=len(stdout_data))
                # gogo writes progress lines to stdout mixed with JSON.
                # Extract non-JSON lines and append them to the log file.
                try:
                    prog_lines = [
                        ln for ln in stdout_data.decode("utf-8", errors="replace").splitlines()
                        if ln.strip() and not ln.startswith("{")
                    ]
                    if prog_lines:
                        with open(log_file, "ab") as lf:
                            lf.write(("\n".join(prog_lines) + "\n").encode())
                except Exception:
                    pass
            else:
                logger.info("gogo finished (no output)", target=target,
                            returncode=proc.returncode)

            return True

        except Exception as e:
            logger.error("gogo runner error", target=target, error=str(e))
            if proc and proc.returncode is None:
                await _terminate_proc(proc)
            return False

    async def run_multiple(
        self,
        targets: List[str],
        output_dir: Path,
        log_file: Path,
        cancel_event: asyncio.Event,
        flags_override: Optional[Dict[str, Any]] = None,
        timeout: Optional[int] = None,
    ) -> List[Path]:
        """Run gogo for each target sequentially. Returns list of output file paths."""
        output_files = []
        for idx, target in enumerate(targets):
            if cancel_event.is_set():
                break
            safe = target.replace("/", "_").replace(":", "_")
            out_file = output_dir / f"gogo_{idx}_{safe}.jsonl"
            success = await self.run(
                target=target,
                output_file=out_file,
                log_file=log_file,
                cancel_event=cancel_event,
                flags_override=flags_override,
                timeout=timeout,
            )
            # 即使 success=False 也尝试使用输出（可能是部分结果）
            if out_file.exists() and out_file.stat().st_size > 0:
                output_files.append(out_file)
        return output_files


async def _terminate_proc(proc: asyncio.subprocess.Process) -> None:
    try:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
    except ProcessLookupError:
        pass
