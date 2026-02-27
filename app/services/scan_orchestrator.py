"""Scan orchestrator: coordinates discovery → ingest → vuln_scan pipeline."""
import asyncio
import ipaddress
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import get_db_session
from app.core.logging import get_logger
from app.models import (
    Asset,
    Port,
    Project,
    Scan,
    ScanStatus,
    ScanType,
    Service,
    Vulnerability,
    VulnStatus,
    WebFinding,
    WebFindingType,
)
from app.services.gogo.parser import parse_file as parse_gogo
from app.services.gogo.runner import GogoRunner
from app.services.nuclei.parser import parse_file as parse_nuclei
from app.services.nuclei.runner import NucleiRunner
from app.services.webcrawl.crawler import WebCrawler
from app.services.webhook_service import notify as _webhook_notify

logger = get_logger(__name__)
settings = get_settings()


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ScanOrchestrator:
    def __init__(self, scan_id: int, cancel_event: asyncio.Event):
        self.scan_id = scan_id
        self.cancel_event = cancel_event
        self.gogo_runner = GogoRunner()
        self.nuclei_runner = NucleiRunner()
        self._log_lines: List[str] = []
        self._log_file: Optional[Path] = None

    def _log(self, msg: str) -> None:
        line = f"[{_now().isoformat()}] {msg}"
        self._log_lines.append(line)
        logger.info(msg, scan_id=self.scan_id)
        if self._log_file:
            try:
                with open(self._log_file, "a") as f:
                    f.write(line + "\n")
            except Exception:
                pass

    async def _update_scan(self, session: AsyncSession, **kwargs) -> None:
        await session.execute(
            update(Scan).where(Scan.id == self.scan_id).values(**kwargs)
        )
        await session.commit()

    async def _get_scan(self, session: AsyncSession) -> Scan:
        result = await session.execute(select(Scan).where(Scan.id == self.scan_id))
        return result.scalar_one()

    async def _get_project(self, session: AsyncSession, project_id: int) -> Project:
        result = await session.execute(select(Project).where(Project.id == project_id))
        return result.scalar_one()

    async def _fire_completion_webhooks(self) -> None:
        """Query scan/project summary then fire scan_completed (and vuln_critical) webhooks."""
        try:
            from sqlalchemy import func
            from app.models import Vulnerability, VulnSeverity

            async with get_db_session() as session:
                scan = await self._get_scan(session)
                project = await self._get_project(session, scan.project_id)

                # Count vulns by severity for this scan
                rows = (await session.execute(
                    select(Vulnerability.severity, func.count(Vulnerability.id))
                    .where(Vulnerability.scan_id == self.scan_id)
                    .group_by(Vulnerability.severity)
                )).all()
                severity_map: dict = {row[0]: row[1] for row in rows}

                critical = severity_map.get("critical", 0)
                high = severity_map.get("high", 0)
                total_vulns = sum(severity_map.values())

                duration_secs = None
                if scan.started_at and scan.completed_at:
                    duration_secs = int(
                        (scan.completed_at - scan.started_at).total_seconds()
                    )

            data = {
                "scan_name": scan.name,
                "project_name": project.name,
                "duration": f"{duration_secs}s" if duration_secs is not None else "-",
                "assets_found": scan.assets_discovered,
                "vulns_total": total_vulns,
                "critical": critical,
                "high": high,
            }
            await _webhook_notify("scan_completed", data)

            if critical + high > 0:
                await _webhook_notify("vuln_critical", {
                    "scan_name": scan.name,
                    "project_name": project.name,
                    "critical_count": critical,
                    "high_count": high,
                })
        except Exception as exc:
            logger.warning("_fire_completion_webhooks error", scan_id=self.scan_id, error=str(exc))

    def _validate_targets_in_scope(self, targets: List[str], scope_cidrs: List[str]) -> List[str]:
        """Filter targets to only those within project scope CIDRs."""
        if not scope_cidrs:
            return targets

        scope_nets = []
        for cidr in scope_cidrs:
            try:
                scope_nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass

        if not scope_nets:
            return targets

        valid = []
        for target in targets:
            try:
                net = ipaddress.ip_network(target, strict=False)
                # Accept if any host in target overlaps with scope
                if any(net.overlaps(scope) for scope in scope_nets):
                    valid.append(target)
                else:
                    self._log(f"Target {target} excluded: outside project scope")
            except ValueError:
                # Non-IP targets (hostnames) pass through
                valid.append(target)
        return valid

    def _get_output_dir(self) -> Path:
        d = settings.DATA_DIR / "scans" / str(self.scan_id)
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _get_log_file(self) -> Path:
        return settings.LOGS_DIR / f"scan_{self.scan_id}.log"

    async def run(self) -> None:
        """Main orchestration entry point."""
        async with get_db_session() as session:
            scan = await self._get_scan(session)
            project = await self._get_project(session, scan.project_id)

            scan_type = scan.scan_type
            targets = list(scan.targets_input or [])

            # Scope validation
            if project.scope_cidrs:
                targets = self._validate_targets_in_scope(targets, project.scope_cidrs)
            if not targets:
                await self._update_scan(
                    session,
                    status=ScanStatus.FAILED,
                    error_message="No valid targets after scope filtering",
                    completed_at=_now(),
                )
                return

            await self._update_scan(session, status=ScanStatus.RUNNING, started_at=_now())
            log_file = self._get_log_file()
            self._log_file = log_file
            output_dir = self._get_output_dir()
            await self._update_scan(session, log_path=str(log_file))

        try:
            if scan_type == ScanType.WEB_CRAWL:
                await self._run_web_crawl_phase(targets, log_file)
            else:
                if scan_type in (ScanType.DISCOVERY, ScanType.FULL):
                    await self._run_discovery_phase(targets, output_dir, log_file)

                if self.cancel_event.is_set():
                    async with get_db_session() as session:
                        await self._update_scan(session, status=ScanStatus.CANCELLED, completed_at=_now())
                    return

                if scan_type in (ScanType.VULN_SCAN, ScanType.FULL):
                    await self._run_vuln_phase(output_dir, log_file)

            async with get_db_session() as session:
                scan = await self._get_scan(session)
                if scan.status not in (ScanStatus.CANCELLED, ScanStatus.FAILED):
                    await self._update_scan(session, status=ScanStatus.COMPLETED, completed_at=_now())
                    asyncio.create_task(self._fire_completion_webhooks())

        except Exception as e:
            logger.exception("Scan orchestrator error", scan_id=self.scan_id, error=str(e))
            async with get_db_session() as session:
                scan = await self._get_scan(session)
                project = await self._get_project(session, scan.project_id)
                await self._update_scan(
                    session,
                    status=ScanStatus.FAILED,
                    error_message=str(e)[:1000],
                    completed_at=_now(),
                )
            asyncio.create_task(_webhook_notify("scan_failed", {
                "scan_name": scan.name,
                "project_name": project.name,
                "error_message": str(e)[:500],
            }))

    async def _run_discovery_phase(
        self,
        targets: List[str],
        output_dir: Path,
        log_file: Path,
    ) -> None:
        self._log(f"Starting discovery for {len(targets)} target(s)")
        output_files = await self.gogo_runner.run_multiple(
            targets=targets,
            output_dir=output_dir,
            log_file=log_file,
            cancel_event=self.cancel_event,
        )

        if self.cancel_event.is_set():
            return

        # Parse all output files
        all_results = []
        for f in output_files:
            all_results.extend(parse_gogo(f))

        self._log(f"Discovery complete: {len(all_results)} results")

        # Store gogo output paths
        output_paths = ",".join(str(f) for f in output_files)
        async with get_db_session() as session:
            scan = await self._get_scan(session)
            await self._ingest_assets(session, scan, all_results)
            await self._update_scan(
                session,
                status=ScanStatus.DISCOVERY_COMPLETE,
                gogo_output_path=output_paths,
                discovery_completed_at=_now(),
                # assets_discovered is already incremented atomically in _ingest_assets
            )

    async def _ingest_assets(self, session: AsyncSession, scan: Scan, results) -> None:
        """Upsert assets and ports from gogo results into the database."""
        from app.services.gogo.models import GogoResult

        now = _now()
        asset_count = 0

        # Group results by IP
        by_ip: dict = {}
        for r in results:
            if not r.ip:
                continue
            if r.ip not in by_ip:
                by_ip[r.ip] = []
            by_ip[r.ip].append(r)

        for ip, ip_results in by_ip.items():
            # Try to find existing asset for this project+ip
            result = await session.execute(
                select(Asset).where(
                    Asset.project_id == scan.project_id,
                    Asset.ip == ip,
                )
            )
            asset = result.scalar_one_or_none()

            hostname = next((r.host for r in ip_results if r.host), None)
            os_guess = next((r.os for r in ip_results if r.os), None)

            if asset is None:
                asset = Asset(
                    project_id=scan.project_id,
                    scan_id=scan.id,
                    ip=ip,
                    hostname=hostname,
                    os_guess=os_guess,
                    is_alive=True,
                    first_seen_at=now,
                    last_seen_at=now,
                )
                session.add(asset)
                await session.flush()
                asset_count += 1
            else:
                asset.hostname = hostname or asset.hostname
                asset.os_guess = os_guess or asset.os_guess
                asset.is_alive = True
                asset.last_seen_at = now

            # Upsert ports
            for r in ip_results:
                if not r.port:
                    continue

                result = await session.execute(
                    select(Port).where(
                        Port.asset_id == asset.id,
                        Port.port_number == r.port,
                        Port.protocol == r.protocol,
                    )
                )
                port = result.scalar_one_or_none()

                if port is None:
                    port = Port(
                        asset_id=asset.id,
                        scan_id=scan.id,
                        port_number=r.port,
                        protocol=r.protocol,
                        state="open",
                        service_name=r.service,
                        banner=r.banner,
                    )
                    session.add(port)
                    await session.flush()
                else:
                    port.service_name = r.service or port.service_name
                    port.banner = r.banner or port.banner

                # Upsert service fingerprint
                if r.title or r.middleware or r.frameworks or r.status_code:
                    existing_svc = await session.execute(
                        select(Service).where(Service.port_id == port.id)
                    )
                    svc = existing_svc.scalar_one_or_none()

                    raw_fp = {
                        "title": r.title,
                        "middleware": r.middleware,
                        "frameworks": r.frameworks,
                    }

                    if svc is None:
                        svc = Service(
                            port_id=port.id,
                            scan_id=scan.id,
                            name=r.service or r.middleware,
                            http_title=r.title,
                            http_status_code=r.status_code,
                            category=r.middleware,
                            raw_fingerprint=raw_fp,
                        )
                        session.add(svc)
                    else:
                        svc.http_title = r.title or svc.http_title
                        svc.http_status_code = r.status_code or svc.http_status_code
                        svc.raw_fingerprint = raw_fp

        await session.commit()

        # Update asset count
        await session.execute(
            update(Scan).where(Scan.id == scan.id).values(
                assets_discovered=Scan.assets_discovered + asset_count
            )
        )
        await session.commit()
        self._log(f"Ingested {asset_count} new assets from {len(results)} results")

    async def _get_scan_targets_for_nuclei(self, scan: Scan, session: AsyncSession) -> List[str]:
        """Build target URL list from discovered assets/ports for nuclei."""
        result = await session.execute(
            select(Asset).where(
                Asset.project_id == scan.project_id,
                Asset.is_alive == True,
            )
        )
        assets = result.scalars().all()

        targets = set()
        http_ports = {80, 8080, 8000, 8888}
        https_ports = {443, 8443}

        for asset in assets:
            ports_result = await session.execute(
                select(Port).where(Port.asset_id == asset.id, Port.state == "open")
            )
            ports = ports_result.scalars().all()

            if not ports:
                targets.add(asset.ip)
                continue

            for port in ports:
                pn = port.port_number
                if pn in http_ports:
                    targets.add(f"http://{asset.ip}:{pn}")
                elif pn in https_ports:
                    targets.add(f"https://{asset.ip}:{pn}")
                else:
                    targets.add(f"{asset.ip}:{pn}")

        return list(targets)

    async def _run_vuln_phase(self, output_dir: Path, log_file: Path) -> None:
        self._log("Starting vulnerability scanning phase")

        async with get_db_session() as session:
            scan = await self._get_scan(session)
            if scan.scan_type == ScanType.VULN_SCAN and scan.targets_input:
                # For standalone vuln_scan, use targets_input directly as nuclei targets
                targets = list(scan.targets_input)
                self._log(f"vuln_scan mode: using {len(targets)} provided targets directly")
            else:
                # For full scan, use all discovered assets/ports in the project
                targets = await self._get_scan_targets_for_nuclei(scan, session)

            if not targets:
                self._log("No targets found for nuclei - skipping vuln scan")
                await self._update_scan(
                    session,
                    status=ScanStatus.COMPLETED,
                    completed_at=_now(),
                )
                return

            tags = list(scan.nuclei_tags or [])
            severity = list(scan.nuclei_severity or [])
            await self._update_scan(
                session,
                status=ScanStatus.VULN_SCANNING,
                vuln_scan_started_at=_now(),
            )

        nuclei_output = output_dir / "nuclei_output.jsonl"
        success = await self.nuclei_runner.run(
            targets=targets,
            output_file=nuclei_output,
            log_file=log_file,
            cancel_event=self.cancel_event,
            tags=tags or None,
            severity=severity or None,
        )

        if self.cancel_event.is_set():
            return

        findings = parse_nuclei(nuclei_output)
        self._log(f"Nuclei found {len(findings)} vulnerabilities")

        async with get_db_session() as session:
            scan = await self._get_scan(session)
            vuln_count = await self._ingest_vulnerabilities(session, scan, findings)
            await self._update_scan(
                session,
                nuclei_output_path=str(nuclei_output),
                vulns_found=scan.vulns_found + vuln_count,
            )

    async def _ingest_vulnerabilities(
        self,
        session: AsyncSession,
        scan: Scan,
        findings,
    ) -> int:
        """Store nuclei findings as Vulnerability records."""
        now = _now()
        inserted = 0
        seen_in_batch: set = set()  # dedup within current nuclei output

        for finding in findings:
            # Try to resolve asset from matched_at URL
            asset_id = None
            port_id = None
            matched_url = finding.matched_at

            # Extract IP from matched_at
            ip = _extract_ip_from_url(matched_url)
            port_num = _extract_port_from_url(matched_url)

            if ip:
                asset_result = await session.execute(
                    select(Asset).where(
                        Asset.project_id == scan.project_id,
                        Asset.ip == ip,
                    )
                )
                asset = asset_result.scalar_one_or_none()
                if asset:
                    asset_id = asset.id

                    if port_num:
                        port_result = await session.execute(
                            select(Port).where(
                                Port.asset_id == asset.id,
                                Port.port_number == port_num,
                            )
                        )
                        port = port_result.scalar_one_or_none()
                        if port:
                            port_id = port.id

            # Dedup within current batch (nuclei may output duplicates)
            batch_key = (finding.template_id, finding.matched_at)
            if batch_key in seen_in_batch:
                continue
            seen_in_batch.add(batch_key)

            # Check for existing vuln with same (project_id, template_id, matched_at)
            # Use project_id (not scan_id) so re-scanning the same target doesn't create duplicates
            existing = await session.execute(
                select(Vulnerability).where(
                    Vulnerability.project_id == scan.project_id,
                    Vulnerability.template_id == finding.template_id,
                    Vulnerability.matched_at == finding.matched_at,
                )
            )
            if existing.scalar_one_or_none() is not None:
                continue

            vuln = Vulnerability(
                project_id=scan.project_id,
                scan_id=scan.id,
                asset_id=asset_id,
                port_id=port_id,
                template_id=finding.template_id,
                template_name=finding.template_name,
                severity=finding.severity,
                cvss_score=finding.cvss_score,
                cve_id=finding.cve_id,
                matched_at=finding.matched_at,
                matcher_name=finding.matcher_name,
                extracted_results=finding.extracted_results,
                curl_command=finding.curl_command,
                request=finding.request,
                response=finding.response,
                tags=finding.tags,
                references=finding.references,
                remediation=finding.remediation,
                status=VulnStatus.OPEN,
            )
            session.add(vuln)
            inserted += 1

        await session.commit()
        return inserted

    # ──────────────────────────────────────────
    # Web crawl phase
    # ──────────────────────────────────────────

    async def _run_web_crawl_phase(self, targets: List[str], log_file: Path) -> None:
        """Crawl each target URL; store WebFinding records."""
        from urllib.parse import urlparse as _urlparse

        self._log(f"Starting web crawl for {len(targets)} target(s)")

        total_files = 0
        total_pii = 0

        async with get_db_session() as session:
            scan = await self._get_scan(session)
            project_id = scan.project_id

        for raw_target in targets:
            if self.cancel_event.is_set():
                break

            # Normalize — accept http(s):// URLs or ip:port (auto http://)
            if not raw_target.startswith(("http://", "https://")):
                raw_target = "http://" + raw_target

            self._log(f"Crawling {raw_target}")

            crawler = WebCrawler(
                target_url=raw_target,
                max_depth=2,
                max_pages=80,
                concurrency=5,
                cancel_event=self.cancel_event,
            )
            try:
                file_findings, pii_findings = await crawler.run()
            except Exception as e:
                self._log(f"Crawl error for {raw_target}: {e}")
                continue

            self._log(
                f"  {raw_target}: {len(file_findings)} file exposures, "
                f"{len(pii_findings)} PII pages"
            )

            # Resolve asset_id from target IP
            parsed = _urlparse(raw_target)
            target_ip = parsed.hostname or ""
            asset_id = None

            async with get_db_session() as session:
                if target_ip:
                    result = await session.execute(
                        select(Asset).where(
                            Asset.project_id == project_id,
                            Asset.ip == target_ip,
                        )
                    )
                    asset = result.scalar_one_or_none()
                    if asset:
                        asset_id = asset.id

                # Store file findings (deduplicate by url within project)
                for ff in file_findings:
                    existing = await session.execute(
                        select(WebFinding).where(
                            WebFinding.project_id == project_id,
                            WebFinding.finding_type == WebFindingType.FILE_EXPOSURE,
                            WebFinding.url == ff.url,
                        )
                    )
                    if existing.scalar_one_or_none() is not None:
                        continue
                    session.add(WebFinding(
                        scan_id=self.scan_id,
                        project_id=project_id,
                        asset_id=asset_id,
                        finding_type=WebFindingType.FILE_EXPOSURE,
                        severity=ff.severity,
                        url=ff.url,
                        page_url=ff.page_url,
                        file_type=ff.file_type,
                        file_name=ff.file_name,
                    ))
                    total_files += 1

                # Store PII findings (one per url per project)
                for pf in pii_findings:
                    existing = await session.execute(
                        select(WebFinding).where(
                            WebFinding.project_id == project_id,
                            WebFinding.finding_type == WebFindingType.PII_LEAK,
                            WebFinding.url == pf.url,
                        )
                    )
                    if existing.scalar_one_or_none() is not None:
                        continue
                    session.add(WebFinding(
                        scan_id=self.scan_id,
                        project_id=project_id,
                        asset_id=asset_id,
                        finding_type=WebFindingType.PII_LEAK,
                        severity=pf.severity,
                        url=pf.url,
                        pii_types=pf.pii_types,
                        pii_samples=pf.pii_samples,
                    ))
                    total_pii += 1

                await session.commit()

        self._log(
            f"Web crawl complete: {total_files} file exposures, {total_pii} PII pages"
        )


def _extract_ip_from_url(url: str) -> Optional[str]:
    """Extract IP address from a URL or host:port string."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        host = parsed.hostname or url.split(":")[0]
        ipaddress.ip_address(host)
        return host
    except Exception:
        return None


def _extract_port_from_url(url: str) -> Optional[int]:
    """Extract port number from a URL."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        if parsed.port:
            return parsed.port
        if parsed.scheme == "http":
            return 80
        if parsed.scheme == "https":
            return 443
    except Exception:
        pass
    return None
