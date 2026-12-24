#!/usr/bin/env python3
"""
cv-job-summary - Commvault job summary reporter.

What it does:
  Collects recent Commvault job records via either the Commvault REST API
  (Command Center / WebConsole) or the local `qcommand` CLI (`qlist`),
  normalises job statuses into actionable categories, and aggregates outcomes
  per subclient in human-readable text or structured JSON (`--json`).

Operational assumptions:
  1. REST mode (`--mode rest` or default when `CV_BASE_URL` / `--base-url` is set):
     - Targets a Commvault Command Center or WebConsole REST base URL
       (for example `https://<host>/commandcenter/api` or
       `https://<host>/webconsole/api`).
     - Authenticates either with a pre-issued token (`CV_TOKEN` / `--token`)
       sent in the `Authtoken` header, or via `POST /Login` using
       `CV_USERNAME` (`--username`) and a password supplied via `CV_PASSWORD`
       (or `--password-file`), base64-encoded as required by Commvault `/Login`.
     - Queries `GET /Job` using `completedJobLookupTime` (in seconds) and
       `jobCategory` (`All` or `Finished`). Requires read permissions on jobs
       and subclients for the authenticating account.
     - Epoch timestamps returned by the REST API are UTC seconds (millisecond
       values are normalised defensively if encountered).
  2. QCommand mode (`--mode qcommand` or fallback when `qlist` is available):
     - Assumes Commvault CLI tools (`qlist`) are installed locally on `PATH`
       or under `--qcommand-dir` / `CV_QCOMMAND_DIR`.
     - Assumes a valid CLI session already exists (from `qlogin`) or a valid
       token file is provided via `--token-file` / `CV_TOKEN_FILE` (`-tf`).
     - Runs `qlist jobhistory` with `-t` / `-e` formatted as `MM/DD/YYYY HH:MM:SS`
       in local system time (CommServe/CLI convention) and optionally `qlist job`
       for active jobs.
     - Parses either XML (if emitted) or fixed-width tabular `qlist` output.
       Because column availability varies slightly across Commvault Feature
       Releases, missing attributes (such as `backupset` or `agent`) are
       reported as `(unknown)` rather than guessed.
  3. No hostnames, credentials, file paths, or customer identifiers are
     hardcoded; all environment-specific settings come from flags or env vars.

How to run:
  # REST API with an access/QSDK token:
  export CV_BASE_URL="https://commserve.example.com/commandcenter/api"
  export CV_TOKEN="<token>"
  ./cv-job-summary --hours 24

  # REST API with username + password env var, showing only subclients with issues:
  export CV_BASE_URL="https://commserve.example.com/webconsole/api"
  export CV_USERNAME="report_ro"
  export CV_PASSWORD="<secret>"
  ./cv-job-summary --hours 48 --only-problems

  # Local qcommand CLI using a qlogin token file and JSON output:
  ./cv-job-summary --mode qcommand --token-file /path/to/cv_token --hours 24 --json
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any


EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_CONFIG_ERROR = 2

DEFAULT_HOURS = 24.0
DEFAULT_TIMEOUT = 30
DEFAULT_PAGE_SIZE = 500
DEFAULT_PASSWORD_ENV = "CV_PASSWORD"
MAX_SAMPLE_ISSUES_PER_SUBCLIENT = 5

OUTCOME_OK = "completed"
OUTCOME_WARN = "completed_with_issues"
OUTCOME_FAILED = "failed"
OUTCOME_KILLED = "killed"
OUTCOME_ACTIVE = "active"
OUTCOME_OTHER = "other"


class ConfigError(Exception):
    """Raised for missing tools, credentials, or invalid configuration."""


class RuntimeReportError(Exception):
    """Raised for API, subprocess, or response parsing failures."""


@dataclass(frozen=True)
class JobRecord:
    """Normalised representation of a single Commvault job."""

    job_id: str
    client: str
    agent: str
    backupset: str
    subclient: str
    subclient_id: str | None
    job_type: str
    raw_status: str
    outcome: str
    start_ts: int | None
    end_ts: int | None
    size_bytes: int | None
    reason: str | None


@dataclass
class SubclientSummary:
    """Aggregated job metrics for a single (client, agent, backupset, subclient)."""

    client: str
    agent: str
    backupset: str
    subclient: str
    subclient_id: str | None = None
    total: int = 0
    completed: int = 0
    completed_with_issues: int = 0
    failed: int = 0
    killed: int = 0
    active: int = 0
    other: int = 0
    total_bytes: int = 0
    last_job: JobRecord | None = None
    issue_jobs: list[JobRecord] = field(default_factory=list)

    def add_job(self, job: JobRecord) -> None:
        self.total += 1
        if not self.subclient_id and job.subclient_id:
            self.subclient_id = job.subclient_id

        if job.outcome == OUTCOME_OK:
            self.completed += 1
        elif job.outcome == OUTCOME_WARN:
            self.completed_with_issues += 1
        elif job.outcome == OUTCOME_FAILED:
            self.failed += 1
        elif job.outcome == OUTCOME_KILLED:
            self.killed += 1
        elif job.outcome == OUTCOME_ACTIVE:
            self.active += 1
        else:
            self.other += 1

        if job.size_bytes is not None and job.size_bytes >= 0:
            self.total_bytes += job.size_bytes

        job_sort_ts = _job_timestamp(job)
        last_sort_ts = _job_timestamp(self.last_job) if self.last_job else -1
        if self.last_job is None or job_sort_ts >= last_sort_ts:
            self.last_job = job

        if job.outcome in (OUTCOME_FAILED, OUTCOME_KILLED, OUTCOME_WARN, OUTCOME_OTHER):
            self.issue_jobs.append(job)

    @property
    def has_issues(self) -> bool:
        return (self.failed + self.killed + self.completed_with_issues + self.other) > 0

    @property
    def severity_key(self) -> tuple[int, int, int, int, str, str]:
        return (
            -(self.failed + self.killed),
            -self.completed_with_issues,
            -self.other,
            -self.total,
            self.client.lower(),
            self.subclient.lower(),
        )


def _job_timestamp(job: JobRecord) -> int:
    if job.end_ts and job.end_ts > 0:
        return job.end_ts
    if job.start_ts and job.start_ts > 0:
        return job.start_ts
    return 0


def _coerce_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(float(text))
    except ValueError:
        return None


def _normalize_epoch(value: Any) -> int | None:
    ts = _coerce_int(value)
    if ts is None or ts <= 0:
        return None
    # Some Commvault endpoints emit epoch milliseconds; normalise to seconds.
    if ts > 10_000_000_000:
        ts //= 1000
    return ts


def _clean_text(value: Any, fallback: str = "(unknown)") -> str:
    if value is None:
        return fallback
    text = str(value).strip()
    return text if text else fallback


def classify_status(raw_status: str) -> str:
    """Map Commvault job status strings into uniform outcome buckets."""
    norm = re.sub(r"\s+", " ", raw_status.strip().lower())
    if not norm:
        return OUTCOME_OTHER

    # Check warning/error completion variants before plain "completed".
    if (
        "completed w/" in norm
        or "completed with" in norm
        or "partial" in norm
        or "committed" in norm
    ):
        return OUTCOME_WARN
    if norm in ("completed", "complete", "success", "succeeded"):
        return OUTCOME_OK
    if "kill" in norm:
        # "Kill Pending" is still transitioning; "Killed" is terminal.
        if "pending" in norm:
            return OUTCOME_ACTIVE
        return OUTCOME_KILLED
    if "fail" in norm or "error" in norm or "aborted" in norm:
        return OUTCOME_FAILED
    if any(
        token in norm
        for token in (
            "running",
            "waiting",
            "pending",
            "queued",
            "suspend",
            "interrupt",
            "initializing",
            "in progress",
        )
    ):
        return OUTCOME_ACTIVE
    return OUTCOME_OTHER


def _format_ts(ts: int | None) -> str:
    if not ts or ts <= 0:
        return "-"
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _format_bytes(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "0 B"
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")
    value = float(num_bytes)
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


def _build_ssl_context(ca_bundle: str | None, insecure: bool) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_bundle:
        if not os.path.isfile(ca_bundle):
            raise ConfigError(f"CA bundle file does not exist: {ca_bundle}")
        return ssl.create_default_context(cafile=ca_bundle)
    return ssl.create_default_context()


def _http_json_request(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
    timeout: int = DEFAULT_TIMEOUT,
    ssl_context: ssl.SSLContext | None = None,
) -> Any:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    data: bytes | None = None
    if payload is not None:
        req_headers.setdefault("Content-Type", "application/json")
        data = json.dumps(payload).encode("utf-8")

    request = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=ssl_context) as resp:
            raw_body = resp.read().decode("utf-8", errors="replace").strip()
    except urllib.error.HTTPError as exc:
        body_snippet = ""
        try:
            body_snippet = exc.read().decode("utf-8", errors="replace").strip()[:400]
        except Exception:
            pass
        hint = ""
        if exc.code in (401, 403):
            hint = " (check token/credentials and job read permissions)"
        raise RuntimeReportError(
            f"HTTP {exc.code} from {url}{hint}"
            + (f": {body_snippet}" if body_snippet else "")
        ) from exc
    except urllib.error.URLError as exc:
        reason = str(exc.reason)
        if "CERTIFICATE_VERIFY_FAILED" in reason:
            raise RuntimeReportError(
                f"TLS verification failed for {url}: {reason}. "
                "Provide --ca-bundle / CV_CA_BUNDLE or --insecure."
            ) from exc
        raise RuntimeReportError(f"Network error calling {url}: {reason}") from exc
    except TimeoutError as exc:
        raise RuntimeReportError(f"Request timed out after {timeout}s: {url}") from exc

    if not raw_body:
        return {}

    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise RuntimeReportError(
            f"Expected JSON from {url}, got non-JSON response: {raw_body[:200]}"
        ) from exc

    # Commvault REST APIs sometimes return HTTP 200 with an embedded errorCode.
    if isinstance(parsed, dict):
        err_code = _coerce_int(parsed.get("errorCode"))
        if err_code is not None and err_code != 0:
            err_msg = parsed.get("errorMessage") or parsed.get("errLogMessage") or "unknown error"
            raise RuntimeReportError(f"Commvault API error {err_code} from {url}: {err_msg}")
    return parsed


def _validate_base_url(base_url: str) -> str:
    cleaned = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError(
            f"Invalid --base-url / CV_BASE_URL '{base_url}'. "
            "Expected e.g. https://commserve.example.com/commandcenter/api"
        )
    return cleaned


def _read_password(password_env: str, password_file: str | None) -> str | None:
    if password_file:
        if not os.path.isfile(password_file):
            raise ConfigError(f"Password file not found: {password_file}")
        try:
            with open(password_file, "r", encoding="utf-8") as fh:
                pw = fh.read().rstrip("\r\n")
        except OSError as exc:
            raise ConfigError(f"Cannot read password file {password_file}: {exc}") from exc
        if not pw:
            raise ConfigError(f"Password file is empty: {password_file}")
        return pw

    env_val = os.environ.get(password_env)
    if env_val is not None and env_val != "":
        return env_val
    return None


def _rest_login(
    base_url: str,
    username: str,
    password: str,
    timeout: int,
    ssl_context: ssl.SSLContext,
) -> str:
    # Commvault /Login expects the UTF-8 password base64-encoded in JSON.
    encoded_pw = base64.b64encode(password.encode("utf-8")).decode("ascii")
    resp = _http_json_request(
        f"{base_url}/Login",
        method="POST",
        payload={"username": username, "password": encoded_pw, "timeout": 30},
        timeout=timeout,
        ssl_context=ssl_context,
    )
    if not isinstance(resp, dict) or not resp.get("token"):
        raise RuntimeReportError("Commvault /Login succeeded but did not return a session token.")
    return str(resp["token"])


def _rest_logout(
    base_url: str,
    token: str,
    timeout: int,
    ssl_context: ssl.SSLContext,
) -> None:
    try:
        _http_json_request(
            f"{base_url}/Logout",
            method="POST",
            headers={"Authtoken": token},
            timeout=min(timeout, 10),
            ssl_context=ssl_context,
        )
    except RuntimeReportError:
        # Best-effort logout; do not mask the generated report or primary error.
        pass


def _parse_rest_job_entry(entry: Any) -> JobRecord | None:
    if not isinstance(entry, dict):
        return None
    summary = entry.get("jobSummary") if isinstance(entry.get("jobSummary"), dict) else entry
    if not isinstance(summary, dict):
        return None

    subclient_obj = summary.get("subclient") if isinstance(summary.get("subclient"), dict) else {}
    dest_client_obj = (
        summary.get("destinationClient")
        if isinstance(summary.get("destinationClient"), dict)
        else {}
    )

    job_id = _clean_text(summary.get("jobId") or entry.get("jobId"), fallback="")
    if not job_id:
        return None

    client = _clean_text(
        subclient_obj.get("clientName")
        or summary.get("clientName")
        or dest_client_obj.get("clientName")
    )
    agent = _clean_text(
        subclient_obj.get("appName")
        or summary.get("appTypeName")
        or summary.get("appName")
    )
    backupset = _clean_text(
        subclient_obj.get("backupsetName")
        or subclient_obj.get("backupSetName")
        or summary.get("backupSetName")
        or summary.get("backupsetName")
    )
    subclient = _clean_text(
        subclient_obj.get("subclientName")
        or summary.get("subclientName")
        or subclient_obj.get("displayName")
    )
    subclient_id_raw = subclient_obj.get("subclientId") or summary.get("subclientId")
    subclient_id = str(subclient_id_raw) if subclient_id_raw not in (None, "", 0, "0") else None

    job_type = _clean_text(
        summary.get("backupLevelName")
        or summary.get("jobType")
        or summary.get("localizedOperationName"),
        fallback="-",
    )
    raw_status = _clean_text(
        summary.get("status") or summary.get("localizedStatus"),
        fallback="Unknown",
    )
    outcome = classify_status(raw_status)

    start_ts = _normalize_epoch(summary.get("jobStartTime") or summary.get("startTime"))
    end_ts = _normalize_epoch(summary.get("jobEndTime") or summary.get("endTime"))
    size_bytes = _coerce_int(
        summary.get("sizeOfApplication")
        if summary.get("sizeOfApplication") is not None
        else summary.get("sizeOfMediaOnDisk")
    )

    reason_raw = (
        summary.get("localizedPendingReason")
        or summary.get("pendingReason")
        or summary.get("delayReason")
        or summary.get("statusMessage")
    )
    reason = str(reason_raw).strip() if reason_raw else None
    if reason == "":
        reason = None

    return JobRecord(
        job_id=job_id,
        client=client,
        agent=agent,
        backupset=backupset,
        subclient=subclient,
        subclient_id=subclient_id,
        job_type=job_type,
        raw_status=raw_status,
        outcome=outcome,
        start_ts=start_ts,
        end_ts=end_ts,
        size_bytes=size_bytes,
        reason=reason,
    )


def fetch_jobs_rest(args: argparse.Namespace, warnings: list[str]) -> list[JobRecord]:
    base_url_raw = args.base_url or os.environ.get("CV_BASE_URL", "")
    if not base_url_raw.strip():
        raise ConfigError(
            "REST mode requires --base-url or CV_BASE_URL "
            "(e.g. https://commserve.example.com/commandcenter/api)."
        )
    base_url = _validate_base_url(base_url_raw)
    ssl_context = _build_ssl_context(args.ca_bundle or os.environ.get("CV_CA_BUNDLE"), args.insecure)

    token = args.token or os.environ.get("CV_TOKEN")
    logged_in_here = False
    if not token:
        username = args.username or os.environ.get("CV_USERNAME")
        password = _read_password(args.password_env, args.password_file)
        if not username or not password:
            raise ConfigError(
                "Missing REST credentials. Provide --token / CV_TOKEN, or both "
                "--username / CV_USERNAME and password via "
                f"${args.password_env} or --password-file."
            )
        token = _rest_login(base_url, username, password, args.timeout, ssl_context)
        logged_in_here = True

    headers = {"Authtoken": token}
    lookback_seconds = max(1, int(round(args.hours * 3600)))
    job_category = "All" if args.include_active else "Finished"

    records: list[JobRecord] = []
    seen_ids: set[str] = set()
    offset = 0
    page_size = max(1, args.page_size)

    try:
        while True:
            query = urllib.parse.urlencode(
                {
                    "completedJobLookupTime": lookback_seconds,
                    "jobCategory": job_category,
                    "limit": page_size,
                    "offset": offset,
                }
            )
            payload = _http_json_request(
                f"{base_url}/Job?{query}",
                method="GET",
                headers=headers,
                timeout=args.timeout,
                ssl_context=ssl_context,
            )

            if isinstance(payload, list):
                raw_jobs = payload
                total_records = None
            elif isinstance(payload, dict):
                raw_jobs = payload.get("jobs") or payload.get("jobList") or []
                total_records = _coerce_int(payload.get("totalRecordsWithoutPaging"))
                if not isinstance(raw_jobs, list):
                    raise RuntimeReportError(
                        "Unexpected /Job response format: 'jobs' field is not a list."
                    )
            else:
                raise RuntimeReportError(
                    f"Unexpected /Job response type: {type(payload).__name__}"
                )

            if not raw_jobs:
                break

            new_in_page = 0
            for item in raw_jobs:
                rec = _parse_rest_job_entry(item)
                if rec is None:
                    warnings.append("Skipped malformed REST job entry without jobId.")
                    continue
                if rec.job_id in seen_ids:
                    continue
                seen_ids.add(rec.job_id)
                records.append(rec)
                new_in_page += 1

            # Stop if the endpoint ignored offset/limit and returned duplicate pages.
            if new_in_page == 0:
                break
            if len(raw_jobs) < page_size:
                break
            offset += len(raw_jobs)
            if total_records is not None and offset >= total_records:
                break
    finally:
        if logged_in_here:
            _rest_logout(base_url, token, args.timeout, ssl_context)

    cutoff_ts = int((datetime.now(timezone.utc) - timedelta(hours=args.hours)).timestamp())
    return _filter_window_rest(records, cutoff_ts, args.include_active)


def _filter_window_rest(
    records: list[JobRecord],
    cutoff_ts: int,
    include_active: bool,
) -> list[JobRecord]:
    filtered: list[JobRecord] = []
    for rec in records:
        if rec.outcome == OUTCOME_ACTIVE:
            if include_active:
                filtered.append(rec)
            continue
        ts = _job_timestamp(rec)
        # Keep records without timestamps rather than silently discarding server results.
        if ts == 0 or ts >= cutoff_ts:
            filtered.append(rec)
    return filtered


def _resolve_qlist_binary(qcommand_dir: str | None) -> str:
    search_dir = qcommand_dir or os.environ.get("CV_QCOMMAND_DIR")
    if search_dir:
        candidate = os.path.join(search_dir, "qlist")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
        raise ConfigError(
            f"`qlist` executable not found or not executable in {search_dir}."
        )
    found = shutil.which("qlist")
    if not found:
        raise ConfigError(
            "`qlist` binary not found on PATH. Install/configure Commvault CLI tools, "
            "pass --qcommand-dir / CV_QCOMMAND_DIR, or use --mode rest."
        )
    return found


def _run_qlist(
    qlist_bin: str,
    subcommand_args: list[str],
    commserve: str | None,
    token_file: str | None,
    timeout: int,
) -> str:
    cmd = [qlist_bin, *subcommand_args]
    if commserve:
        cmd.extend(["-cs", commserve])
    if token_file:
        cmd.extend(["-tf", token_file])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ConfigError(f"Failed to execute {qlist_bin}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeReportError(
            f"Command timed out after {timeout}s: {' '.join(cmd)}"
        ) from exc

    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    combined = f"{stdout}\n{stderr}".strip()

    if _is_qlist_empty_message(combined):
        return ""

    if proc.returncode != 0:
        lower = combined.lower()
        if any(tok in lower for tok in ("qlogin", "not logged in", "token", "login", "auth")):
            raise ConfigError(
                f"Commvault CLI authentication failed running `{' '.join(cmd)}`: {combined}. "
                "Run `qlogin` first or supply a valid --token-file / CV_TOKEN_FILE."
            )
        raise RuntimeReportError(
            f"Command `{' '.join(cmd)}` exited with status {proc.returncode}: {combined}"
        )

    return stdout


def _is_qlist_empty_message(text: str) -> bool:
    lower = text.strip().lower()
    if not lower:
        return True
    return any(
        phrase in lower
        for phrase in (
            "no jobs found",
            "no records found",
            "no active jobs",
            "no job history",
        )
    )


def _parse_qlist_time(raw_value: str) -> int | None:
    text = raw_value.strip()
    if not text or text in ("-", "N/A", "0"):
        return None
    if text.isdigit():
        return _normalize_epoch(text)
    for fmt in (
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ):
        try:
            # qlist emits timestamps in local system/CommServe time unless ISO-Z.
            dt = datetime.strptime(text, fmt)
            return int(dt.astimezone().timestamp())
        except ValueError:
            continue
    return None


def _map_qlist_field(header_name: str) -> str | None:
    key = re.sub(r"[^A-Z0-9]", "", header_name.upper())
    mapping = {
        "JOBID": "job_id",
        "JOB": "job_id",
        "CLIENT": "client",
        "CLIENTNAME": "client",
        "AGENT": "agent",
        "IDA": "agent",
        "APPTYPE": "agent",
        "APPTYPENAME": "agent",
        "BACKUPSET": "backupset",
        "BACKUPSETNAME": "backupset",
        "SUBCLIENT": "subclient",
        "SUBCLIENTNAME": "subclient",
        "SUBCLIENTID": "subclient_id",
        "JOBTYPE": "job_type",
        "BACKUPLEVEL": "job_type",
        "OPERATION": "job_type",
        "STATUS": "raw_status",
        "JOBSTATUS": "raw_status",
        "STARTTIME": "start_time",
        "ENDTIME": "end_time",
        "SIZE": "size_bytes",
        "APPLICATIONSIZE": "size_bytes",
        "PENDINGREASON": "reason",
        "DELAYREASON": "reason",
    }
    return mapping.get(key)


def _parse_qlist_xml(output: str, warnings: list[str]) -> list[JobRecord]:
    try:
        root = ET.fromstring(output)
    except ET.ParseError as exc:
        raise RuntimeReportError(f"Failed to parse XML output from qlist: {exc}") from exc

    records: list[JobRecord] = []
    # Match common Commvault XML job elements defensively without assuming a single tag name.
    candidates = [
        elem
        for elem in root.iter()
        if elem.tag.lower() in ("jobsummary", "job", "row", "record")
        and (elem.attrib or list(elem))
    ]
    for elem in candidates:
        fields: dict[str, str] = {}
        for attr_k, attr_v in elem.attrib.items():
            mapped = _map_qlist_field(attr_k)
            if mapped and attr_v is not None:
                fields[mapped] = attr_v.strip()
        for child in elem:
            mapped = _map_qlist_field(child.tag)
            if mapped and child.text:
                fields[mapped] = child.text.strip()

        job_id = fields.get("job_id", "")
        if not job_id:
            continue
        raw_status = fields.get("raw_status") or "Unknown"
        records.append(
            JobRecord(
                job_id=job_id,
                client=_clean_text(fields.get("client")),
                agent=_clean_text(fields.get("agent")),
                backupset=_clean_text(fields.get("backupset")),
                subclient=_clean_text(fields.get("subclient")),
                subclient_id=fields.get("subclient_id") or None,
                job_type=_clean_text(fields.get("job_type"), fallback="-"),
                raw_status=raw_status,
                outcome=classify_status(raw_status),
                start_ts=_parse_qlist_time(fields.get("start_time", "")),
                end_ts=_parse_qlist_time(fields.get("end_time", "")),
                size_bytes=_coerce_int(fields.get("size_bytes")),
                reason=fields.get("reason") or None,
            )
        )
    if not records and candidates:
        warnings.append("qlist XML contained job elements without recognizable jobId fields.")
    return records


def _parse_qlist_tabular(output: str, warnings: list[str]) -> list[JobRecord]:
    lines = [line.rstrip("\r\n") for line in output.splitlines() if line.strip()]
    if not lines or _is_qlist_empty_message(output):
        return []

    header_idx: int | None = None
    col_specs: list[tuple[int, str]] = []
    for idx, line in enumerate(lines):
        # Locate the header line by checking for JOBID alongside STATUS or CLIENT.
        upper = line.upper()
        if ("JOBID" in upper or "JOB ID" in upper) and ("STATUS" in upper or "CLIENT" in upper):
            # Split header labels on 2+ spaces so single-spaced labels like "JOB ID" stay intact.
            matches = list(re.finditer(r"\S+(?: \S+)*", line))
            if len(matches) >= 3:
                header_idx = idx
                col_specs = [(m.start(), m.group(0)) for m in matches]
                break

    if header_idx is None:
        raise RuntimeReportError(
            "Unable to recognise qlist output format (no header row with JOBID/STATUS found)."
        )

    mapped_cols = [_map_qlist_field(name) for _, name in col_specs]
    records: list[JobRecord] = []

    for line in lines[header_idx + 1 :]:
        stripped = line.strip()
        if not stripped or set(stripped) <= {"-", "=", "_"}:
            continue
        if _is_qlist_empty_message(stripped):
            continue

        row_fields: dict[str, str] = {}
        # Prefer fixed-width slicing from header column offsets so multi-word
        # statuses ("Completed w/ one or more errors") and timestamps stay whole.
        for col_i, (start, _) in enumerate(col_specs):
            field_name = mapped_cols[col_i]
            if not field_name:
                continue
            end = col_specs[col_i + 1][0] if col_i + 1 < len(col_specs) else len(line)
            value = line[start:end].strip() if start < len(line) else ""
            if value:
                row_fields[field_name] = value

        # Fallback to 2+ space splitting if fixed-width slicing missed job_id.
        if not row_fields.get("job_id"):
            parts = re.split(r"\s{2,}", stripped)
            if len(parts) == len(col_specs):
                row_fields = {}
                for col_i, val in enumerate(parts):
                    field_name = mapped_cols[col_i]
                    if field_name and val.strip():
                        row_fields[field_name] = val.strip()

        job_id = row_fields.get("job_id", "")
        if not job_id or not re.match(r"^\d+$", job_id):
            warnings.append(f"Skipped unparseable qlist row: {stripped[:120]}")
            continue

        raw_status = row_fields.get("raw_status") or "Unknown"
        records.append(
            JobRecord(
                job_id=job_id,
                client=_clean_text(row_fields.get("client")),
                agent=_clean_text(row_fields.get("agent")),
                backupset=_clean_text(row_fields.get("backupset")),
                subclient=_clean_text(row_fields.get("subclient")),
                subclient_id=row_fields.get("subclient_id") or None,
                job_type=_clean_text(row_fields.get("job_type"), fallback="-"),
                raw_status=raw_status,
                outcome=classify_status(raw_status),
                start_ts=_parse_qlist_time(row_fields.get("start_time", "")),
                end_ts=_parse_qlist_time(row_fields.get("end_time", "")),
                size_bytes=_coerce_int(row_fields.get("size_bytes")),
                reason=row_fields.get("reason") or None,
            )
        )
    return records


def _parse_qlist_output(output: str, warnings: list[str]) -> list[JobRecord]:
    stripped = output.strip()
    if not stripped or _is_qlist_empty_message(stripped):
        return []
    if stripped.startswith("<"):
        return _parse_qlist_xml(stripped, warnings)
    return _parse_qlist_tabular(stripped, warnings)


def fetch_jobs_qcommand(args: argparse.Namespace, warnings: list[str]) -> list[JobRecord]:
    qlist_bin = _resolve_qlist_binary(args.qcommand_dir)
    commserve = args.commserve or os.environ.get("CV_COMMSERVE")
    token_file = args.token_file or os.environ.get("CV_TOKEN_FILE")
    if token_file and not os.path.isfile(token_file):
        raise ConfigError(f"Commvault token file not found: {token_file}")

    now_local = datetime.now().astimezone()
    start_local = now_local - timedelta(hours=args.hours)
    start_str = start_local.strftime("%m/%d/%Y %H:%M:%S")
    end_str = now_local.strftime("%m/%d/%Y %H:%M:%S")

    by_job_id: dict[str, JobRecord] = {}

    history_out = _run_qlist(
        qlist_bin,
        ["jobhistory", "-t", start_str, "-e", end_str],
        commserve=commserve,
        token_file=token_file,
        timeout=args.timeout,
    )
    for rec in _parse_qlist_output(history_out, warnings):
        by_job_id[rec.job_id] = rec

    if args.include_active:
        try:
            active_out = _run_qlist(
                qlist_bin,
                ["job"],
                commserve=commserve,
                token_file=token_file,
                timeout=args.timeout,
            )
            for rec in _parse_qlist_output(active_out, warnings):
                # Prefer active job view if a job appears in both lists.
                by_job_id[rec.job_id] = rec
        except RuntimeReportError as exc:
            warnings.append(f"Failed to query active jobs via `qlist job`: {exc}")

    return list(by_job_id.values())


def filter_records(
    records: list[JobRecord],
    client_filter: str | None,
    subclient_filter: str | None,
) -> list[JobRecord]:
    client_needle = client_filter.strip().lower() if client_filter else None
    subclient_needle = subclient_filter.strip().lower() if subclient_filter else None

    result: list[JobRecord] = []
    for rec in records:
        if client_needle and client_needle not in rec.client.lower():
            continue
        if subclient_needle and subclient_needle not in rec.subclient.lower():
            continue
        result.append(rec)
    return result


def aggregate_by_subclient(
    records: list[JobRecord],
    only_problems: bool,
    sort_by: str,
) -> list[SubclientSummary]:
    groups: dict[tuple[str, str, str, str], SubclientSummary] = {}
    for rec in records:
        key = (rec.client, rec.agent, rec.backupset, rec.subclient)
        group = groups.get(key)
        if group is None:
            group = SubclientSummary(
                client=rec.client,
                agent=rec.agent,
                backupset=rec.backupset,
                subclient=rec.subclient,
            )
            groups[key] = group
        group.add_job(rec)

    summaries = list(groups.values())
    if only_problems:
        summaries = [s for s in summaries if s.has_issues]

    if sort_by == "total":
        summaries.sort(key=lambda s: (-s.total, s.client.lower(), s.subclient.lower()))
    elif sort_by == "name":
        summaries.sort(key=lambda s: (s.client.lower(), s.backupset.lower(), s.subclient.lower()))
    else:
        summaries.sort(key=lambda s: s.severity_key)

    return summaries


def build_totals(records: list[JobRecord], summaries: list[SubclientSummary]) -> dict[str, Any]:
    counts: dict[str, int] = defaultdict(int)
    for rec in records:
        counts[rec.outcome] += 1

    finished = (
        counts[OUTCOME_OK]
        + counts[OUTCOME_WARN]
        + counts[OUTCOME_FAILED]
        + counts[OUTCOME_KILLED]
    )
    clean_rate = round((counts[OUTCOME_OK] / finished) * 100.0, 1) if finished > 0 else None

    return {
        "total_jobs": len(records),
        "subclients": len(summaries),
        "completed": counts[OUTCOME_OK],
        "completed_with_issues": counts[OUTCOME_WARN],
        "failed": counts[OUTCOME_FAILED],
        "killed": counts[OUTCOME_KILLED],
        "active": counts[OUTCOME_ACTIVE],
        "other": counts[OUTCOME_OTHER],
        "finished_clean_rate_pct": clean_rate,
    }


def _job_to_dict(job: JobRecord | None) -> dict[str, Any] | None:
    if job is None:
        return None
    return {
        "job_id": job.job_id,
        "job_type": job.job_type,
        "status": job.raw_status,
        "outcome": job.outcome,
        "start_time": _format_ts(job.start_ts) if job.start_ts else None,
        "end_time": _format_ts(job.end_ts) if job.end_ts else None,
        "start_epoch": job.start_ts,
        "end_epoch": job.end_ts,
        "size_bytes": job.size_bytes,
        "reason": job.reason,
    }


def render_json(
    source: str,
    args: argparse.Namespace,
    totals: dict[str, Any],
    summaries: list[SubclientSummary],
    warnings: list[str],
) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": source,
        "window_hours": args.hours,
        "include_active": args.include_active,
        "filters": {
            "client": args.client,
            "subclient": args.subclient,
            "only_problems": args.only_problems,
        },
        "summary": totals,
        "subclients": [
            {
                "client": s.client,
                "agent": s.agent,
                "backupset": s.backupset,
                "subclient": s.subclient,
                "subclient_id": s.subclient_id,
                "total": s.total,
                "completed": s.completed,
                "completed_with_issues": s.completed_with_issues,
                "failed": s.failed,
                "killed": s.killed,
                "active": s.active,
                "other": s.other,
                "total_bytes": s.total_bytes,
                "last_job": _job_to_dict(s.last_job),
                "issue_jobs": [
                    _job_to_dict(j)
                    for j in sorted(
                        s.issue_jobs, key=_job_timestamp, reverse=True
                    )[:MAX_SAMPLE_ISSUES_PER_SUBCLIENT]
                ],
            }
            for s in summaries
        ],
        "warnings": warnings,
    }
    return json.dumps(payload, indent=2)


def _truncate(text: str, width: int) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def render_human(
    source: str,
    args: argparse.Namespace,
    totals: dict[str, Any],
    summaries: list[SubclientSummary],
    warnings: list[str],
) -> str:
    lines: list[str] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rate_str = (
        f"{totals['finished_clean_rate_pct']}%"
        if totals["finished_clean_rate_pct"] is not None
        else "n/a"
    )

    lines.append(f"Commvault Job Summary ({source.upper()}) | Window: last {args.hours:g}h | {now_str}")
    filter_parts: list[str] = []
    if args.client:
        filter_parts.append(f"client~{args.client}")
    if args.subclient:
        filter_parts.append(f"subclient~{args.subclient}")
    if args.only_problems:
        filter_parts.append("only-problems")
    if filter_parts:
        lines.append(f"Filters: {', '.join(filter_parts)}")

    lines.append(
        f"Totals: {totals['total_jobs']} jobs across {totals['subclients']} subclients | "
        f"OK={totals['completed']} Warn/Err={totals['completed_with_issues']} "
        f"Failed={totals['failed']} Killed={totals['killed']} "
        f"Active={totals['active']} Other={totals['other']} | Clean rate={rate_str}"
    )

    if warnings:
        lines.append("")
        lines.append("Warnings:")
        for w in warnings:
            lines.append(f"  - {w}")

    if not summaries:
        lines.append("")
        if args.only_problems and totals["total_jobs"] > 0:
            lines.append("No subclients with failures, killed jobs, or warnings in this window.")
        else:
            lines.append("No jobs matched the specified window and filters.")
        return "\n".join(lines)

    headers = [
        "CLIENT",
        "AGENT",
        "BACKUPSET",
        "SUBCLIENT",
        "TOT",
        "OK",
        "WARN",
        "FAIL",
        "KILL",
        "ACT",
        "DATA",
        "LAST OUTCOME",
        "LAST RUN",
    ]
    rows: list[list[str]] = []
    for s in summaries:
        last_status = s.last_job.raw_status if s.last_job else "-"
        last_ts = _format_ts(_job_timestamp(s.last_job)) if s.last_job else "-"
        rows.append(
            [
                _truncate(s.client, 24),
                _truncate(s.agent, 20),
                _truncate(s.backupset, 18),
                _truncate(s.subclient, 24),
                str(s.total),
                str(s.completed),
                str(s.completed_with_issues),
                str(s.failed),
                str(s.killed),
                str(s.active),
                _format_bytes(s.total_bytes),
                _truncate(last_status, 28),
                last_ts,
            ]
        )

    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))

    right_align = {4, 5, 6, 7, 8, 9, 10}

    def fmt_row(cells: list[str]) -> str:
        formatted = []
        for idx, cell in enumerate(cells):
            if idx in right_align:
                formatted.append(cell.rjust(widths[idx]))
            else:
                formatted.append(cell.ljust(widths[idx]))
        return "  ".join(formatted)

    lines.append("")
    lines.append(fmt_row(headers))
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append(fmt_row(row))

    problem_subs = [s for s in summaries if s.issue_jobs]
    if problem_subs:
        lines.append("")
        lines.append("Actionable Issues (most recent jobs per affected subclient):")
        for s in problem_subs:
            lines.append(f"  * {s.client} / {s.backupset} / {s.subclient} ({s.agent})")
            recent_issues = sorted(s.issue_jobs, key=_job_timestamp, reverse=True)
            for j in recent_issues[:MAX_SAMPLE_ISSUES_PER_SUBCLIENT]:
                ts_str = _format_ts(_job_timestamp(j))
                detail = f" — {j.reason}" if j.reason else ""
                lines.append(
                    f"      Job {j.job_id} [{j.job_type}] {j.raw_status} @ {ts_str}{detail}"
                )
            extra = len(recent_issues) - MAX_SAMPLE_ISSUES_PER_SUBCLIENT
            if extra > 0:
                lines.append(f"      ... and {extra} more issue job(s) in this window")

    return "\n".join(lines)


def resolve_mode(args: argparse.Namespace) -> str:
    if args.mode != "auto":
        return args.mode
    if (args.base_url or os.environ.get("CV_BASE_URL", "").strip()):
        return "rest"
    if args.qcommand_dir or os.environ.get("CV_QCOMMAND_DIR") or shutil.which("qlist"):
        return "qcommand"
    raise ConfigError(
        "Could not determine collection mode automatically: neither --base-url / CV_BASE_URL "
        "is set nor is `qlist` available on PATH. Specify --mode rest or --mode qcommand."
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="cv-job-summary",
        description="Summarise Commvault job outcomes by subclient via REST API or qcommand.",
    )
    parser.add_argument(
        "--mode",
        choices=("auto", "rest", "qcommand"),
        default="auto",
        help="Collection backend (default: auto-detect REST if CV_BASE_URL/--base-url is set, else qcommand).",
    )
    parser.add_argument(
        "--hours",
        type=float,
        default=DEFAULT_HOURS,
        help=f"Lookback window in hours (default: {DEFAULT_HOURS:g}).",
    )
    parser.add_argument(
        "--include-active",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Include active/running/pending jobs in addition to finished jobs (default: true).",
    )
    parser.add_argument(
        "--client",
        help="Filter jobs where client name contains this case-insensitive substring.",
    )
    parser.add_argument(
        "--subclient",
        help="Filter jobs where subclient name contains this case-insensitive substring.",
    )
    parser.add_argument(
        "--only-problems",
        action="store_true",
        help="Only show subclients with failed, killed, warning, or unknown-status jobs.",
    )
    parser.add_argument(
        "--sort",
        choices=("failures", "total", "name"),
        default="failures",
        help="Sort subclients by severity (failures), job volume (total), or name (default: failures).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"HTTP/command timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of the human-readable report.",
    )

    rest_group = parser.add_argument_group("REST API options")
    rest_group.add_argument(
        "--base-url",
        help="Commvault REST API base URL (env: CV_BASE_URL), e.g. https://<host>/commandcenter/api.",
    )
    rest_group.add_argument(
        "--token",
        help="Commvault Authtoken / QSDK token (env: CV_TOKEN).",
    )
    rest_group.add_argument(
        "--username",
        help="Username for /Login when no token is provided (env: CV_USERNAME).",
    )
    rest_group.add_argument(
        "--password-env",
        default=DEFAULT_PASSWORD_ENV,
        help=f"Env var holding the password for /Login (default: {DEFAULT_PASSWORD_ENV}).",
    )
    rest_group.add_argument(
        "--password-file",
        help="Path to file containing password for /Login (safer than CLI flags).",
    )
    rest_group.add_argument(
        "--page-size",
        type=int,
        default=DEFAULT_PAGE_SIZE,
        help=f"REST pagination page size (default: {DEFAULT_PAGE_SIZE}).",
    )
    rest_group.add_argument(
        "--ca-bundle",
        help="Path to CA certificate bundle for internal TLS verification (env: CV_CA_BUNDLE).",
    )
    rest_group.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (use only for trusted lab endpoints).",
    )

    qcmd_group = parser.add_argument_group("qcommand CLI options")
    qcmd_group.add_argument(
        "--qcommand-dir",
        help="Directory containing Commvault `qlist` binary (env: CV_QCOMMAND_DIR).",
    )
    qcmd_group.add_argument(
        "--commserve",
        help="CommServe name passed to qlist -cs (env: CV_COMMSERVE).",
    )
    qcmd_group.add_argument(
        "--token-file",
        help="Token file created by `qlogin -f` passed to qlist -tf (env: CV_TOKEN_FILE).",
    )

    args = parser.parse_args(argv)
    if args.hours <= 0:
        parser.error("--hours must be greater than 0.")
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0.")
    if args.page_size <= 0:
        parser.error("--page-size must be greater than 0.")
    return args


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv if argv is not None else sys.argv[1:])
        mode = resolve_mode(args)
        warnings: list[str] = []

        if mode == "rest":
            raw_records = fetch_jobs_rest(args, warnings)
        else:
            raw_records = fetch_jobs_qcommand(args, warnings)

        filtered_records = filter_records(raw_records, args.client, args.subclient)
        summaries = aggregate_by_subclient(
            filtered_records,
            only_problems=args.only_problems,
            sort_by=args.sort,
        )
        totals = build_totals(filtered_records, summaries)

        if args.json:
            print(render_json(mode, args, totals, summaries, warnings))
        else:
            print(render_human(mode, args, totals, summaries, warnings))
        return EXIT_OK
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    except RuntimeReportError as exc:
        print(f"Execution error: {exc}", file=sys.stderr)
        return EXIT_RUNTIME_ERROR


if __name__ == "__main__":
    sys.exit(main())
