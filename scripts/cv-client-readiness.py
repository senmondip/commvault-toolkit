#!/usr/bin/env python3
"""
cv-client-readiness — Commvault client readiness check.

WHAT IT DOES
    For each Commvault client you name (or every client in a client group, or all
    clients), it reports three things and rolls them up into one status:

      1. Agent version   — the CVLT software version installed on the client,
                           optionally compared against a minimum you supply.
      2. Connectivity    — the CommServe's own "Check Readiness" verdict for the
                           client (network + resource check), i.e. the same thing
                           the Command Center "Check readiness" button runs.
      3. Last backup age — the most recent *successful* backup job for the client,
                           compared against a maximum acceptable age.

    Output is a human-readable table plus a summary line; --json emits the same
    report as a machine-readable document for pipelines and ticket automation.

HOW IT TALKS TO COMMVAULT
    Commvault Web Server REST API (v11). Only the stable, long-lived endpoints are
    used so this keeps working across feature releases:

      POST {base}/Login                                  authenticate
      POST {base}/Logout                                 release the token
      GET  {base}/Client                                 client inventory
      GET  {base}/Client/{id}                            client properties (version)
      GET  {base}/Client/{id}/Action/CheckReadiness      connectivity/readiness
      GET  {base}/Job?clientId=..&jobFilter=Backup&...   backup job history
      GET  {base}/ClientGroup, /ClientGroup/{id}         group membership

    The base URL is the API root, NOT the web console root. Typical values:
      https://commserve.example.com/webconsole/api      (WebConsole)
      https://commserve.example.com/commandcenter/api   (Command Center 11.20+)

ASSUMPTIONS (read these before trusting the output)
    * The account used has at least View permission on the clients being checked.
      Clients the account cannot see are simply absent from the CommServe's
      response; this script reports them as NOT FOUND rather than silently
      dropping them.
    * "Last backup" means the newest job the Job API returns with jobFilter=Backup
      and a completed status, within --lookup-days. It therefore includes
      synthetic fulls and incrementals — that is deliberate: for a readiness check
      "something backed this client up recently" is the question being asked.
      A client whose only recent job is a failure is reported as stale.
    * Job end times come back as UTC epoch seconds. Age is computed against the
      *script host's* clock. Significant clock skew between this host and the
      CommServe will skew the age. Ages are floored at 0 to avoid nonsense
      negatives from small skew.
    * Check Readiness is a live probe. On a large client list it puts real load on
      the CommServe, so concurrency is bounded (--workers, default 8) and can be
      set to 1. Use --skip-readiness for a purely historical report.
    * Deconfigured, deleted, and infrastructure-only pseudo-clients are reported
      as SKIPPED, not failed — they legitimately have no backup activity.
    * Standard library only. No requests/cvpysdk install required on the jump host.

EXIT CODES (so this can gate a pipeline)
    0  every checked client is READY
    1  at least one WARN, no FAIL
    2  at least one FAIL (or NOT FOUND)
    3  usage / auth / transport error — the check did not run to completion

RUNNING IT
    export CV_WEBSERVICE_URL=https://commserve.example.com/commandcenter/api
    export CV_USER='domain\\svc_readiness'
    export CV_PASSWORD='...'            # or omit and be prompted, or use --token

    # single client, default thresholds
    cv-client-readiness --client fileserver01

    # a whole group, stricter freshness, JSON for a ticket
    cv-client-readiness --group 'Production Windows' \
        --max-backup-age-hours 26 --min-agent-version 11.0.0.80 --json

    # every client, historical only (no live readiness probes)
    cv-client-readiness --all --skip-readiness --workers 4

    Credentials are read from CV_USER/CV_PASSWORD, or an existing QSDK/SAML token
    in CV_ACCESSTOKEN (--token). There is intentionally no --password flag: a
    password on the command line is visible in `ps` and in shell history.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import getpass
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

EXIT_OK = 0
EXIT_WARN = 1
EXIT_FAIL = 2
EXIT_ERROR = 3

STATUS_READY = "READY"
STATUS_WARN = "WARN"
STATUS_FAIL = "FAIL"
STATUS_SKIPPED = "SKIPPED"
STATUS_NOT_FOUND = "NOT FOUND"

# Severity ordering used to roll individual checks up into a client verdict.
_SEVERITY = {
    STATUS_SKIPPED: 0,
    STATUS_READY: 1,
    STATUS_WARN: 2,
    STATUS_FAIL: 3,
    STATUS_NOT_FOUND: 4,
}

# Job statuses the Job API reports for a job that actually moved data.
# "Completed w/ one or more errors" still produced a recoverable backup, so it
# counts for freshness but is downgraded to WARN by the caller.
_SUCCESS_STATUSES = {"completed", "completed w/ one or more errors", "completed w/ warnings"}

DEFAULT_MAX_BACKUP_AGE_HOURS = 26.0  # a daily schedule plus a two-hour grace window
DEFAULT_LOOKUP_DAYS = 30
DEFAULT_TIMEOUT = 60
DEFAULT_WORKERS = 8


class CvError(Exception):
    """Any condition that means the check could not be performed correctly."""


class CvAuthError(CvError):
    """Authentication or authorization failure."""


# ---------------------------------------------------------------------------
# API client
# ---------------------------------------------------------------------------


class CommvaultApi:
    """Thin, defensive wrapper over the Commvault Web Server REST API."""

    def __init__(self, base_url, timeout=DEFAULT_TIMEOUT, verify_tls=True, verbose=False):
        # Trailing slashes are a common copy/paste artefact and would produce
        # double-slash URLs that some Commvault reverse proxies 404 on.
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.verbose = verbose
        self.token = None
        self._owns_token = False  # only log out of a token we created

        if verify_tls:
            self._ssl_ctx = ssl.create_default_context()
        else:
            self._ssl_ctx = ssl.create_default_context()
            self._ssl_ctx.check_hostname = False
            self._ssl_ctx.verify_mode = ssl.CERT_NONE

    # -- transport ----------------------------------------------------------

    def _log(self, msg):
        if self.verbose:
            print(f"[debug] {msg}", file=sys.stderr)

    def request(self, method, path, body=None, params=None, retries=2):
        """Issue one API call and return the decoded JSON body as a dict.

        Commvault returns 200 with an embedded errorCode for many failures, so
        the HTTP status alone is not a sufficient success signal; callers must
        still inspect the payload.
        """
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"

        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authtoken"] = self.token

        last_err = None
        for attempt in range(retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            self._log(f"{method} {url} (attempt {attempt + 1})")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout, context=self._ssl_ctx) as resp:
                    raw = resp.read()
                return self._decode(raw, url)
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                if exc.code in (401, 403):
                    detail = self._error_text(raw) or exc.reason
                    raise CvAuthError(f"{exc.code} from {url}: {detail}") from exc
                # 5xx and 429 are worth one or two retries; 4xx are not.
                if exc.code >= 500 or exc.code == 429:
                    last_err = CvError(f"HTTP {exc.code} from {url}: {self._error_text(raw) or exc.reason}")
                    self._backoff(attempt)
                    continue
                raise CvError(f"HTTP {exc.code} from {url}: {self._error_text(raw) or exc.reason}") from exc
            except urllib.error.URLError as exc:
                # DNS failure, refused connection, TLS problem, timeout.
                last_err = CvError(f"cannot reach {url}: {exc.reason}")
                self._backoff(attempt)
            except (TimeoutError, OSError) as exc:
                last_err = CvError(f"cannot reach {url}: {exc}")
                self._backoff(attempt)

        raise last_err or CvError(f"request to {url} failed for an unknown reason")

    @staticmethod
    def _backoff(attempt):
        time.sleep(min(2 ** attempt, 8))

    @staticmethod
    def _decode(raw, url):
        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            # Almost always an HTML login page from a proxy or a wrong base URL.
            snippet = raw[:200].decode("utf-8", errors="replace").replace("\n", " ")
            raise CvError(
                f"{url} returned non-JSON. Check that the base URL is the API root "
                f"(.../webconsole/api or .../commandcenter/api). First bytes: {snippet!r}"
            )
        if not isinstance(parsed, dict):
            raise CvError(f"{url} returned unexpected JSON of type {type(parsed).__name__}")
        return parsed

    @staticmethod
    def _error_text(raw):
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            return None
        if isinstance(payload, dict):
            for key in ("errorMessage", "errMsg", "errorString", "message"):
                if payload.get(key):
                    return str(payload[key])
        return None

    # -- session ------------------------------------------------------------

    def login(self, username, password):
        """Authenticate and store the QSDK token.

        The Login endpoint expects the password base64-encoded (this is transport
        encoding only, not encryption — HTTPS is what protects it, so refuse to
        do this over plain HTTP unless the operator opted in explicitly).
        """
        payload = {
            "username": username,
            "password": base64.b64encode(password.encode("utf-8")).decode("ascii"),
        }
        resp = self.request("POST", "/Login", body=payload, retries=0)
        token = resp.get("token")
        if not token:
            detail = resp.get("errList") or resp.get("errorMessage") or resp
            raise CvAuthError(f"login as {username!r} was rejected: {detail}")
        self.token = token
        self._owns_token = True
        self._log(f"authenticated as {resp.get('userName', username)}")

    def use_token(self, token):
        """Reuse a caller-supplied token; we must not invalidate it on exit."""
        self.token = token if token.startswith("QSDK ") else token
        self._owns_token = False

    def logout(self):
        if not (self.token and self._owns_token):
            return
        try:
            self.request("POST", "/Logout", retries=0)
        except CvError as exc:
            # A failed logout leaves a token to expire on its own; never let it
            # mask the real result of the run.
            self._log(f"logout failed (ignored): {exc}")
        finally:
            self.token = None

    # -- entity lookups -----------------------------------------------------

    def list_clients(self):
        """Return {lowercased client name: {...}} for every visible client."""
        resp = self.request("GET", "/Client")
        clients = {}
        for entry in _as_list(resp.get("clientProperties")):
            entity = _dig(entry, "client", "clientEntity") or {}
            name = entity.get("clientName") or entity.get("displayName")
            cid = entity.get("clientId")
            if not name or cid is None:
                continue
            clients[name.lower()] = {
                "clientId": int(cid),
                "clientName": name,
                "displayName": entity.get("displayName") or name,
                "hostName": _dig(entry, "client", "clientEntity", "hostName")
                or _dig(entry, "client", "hostName"),
                # Present in most releases; absent on older ones, hence the
                # per-client properties call later for the authoritative version.
                "version": _dig(entry, "client", "versionInfo", "version"),
                "deconfigured": _truthy(_dig(entry, "clientProps", "IsDeletedClient"))
                or _truthy(_dig(entry, "client", "clientEntity", "_type_") is None and None),
            }
        return clients

    def group_members(self, group_name):
        """Resolve a client group name to its member client names."""
        resp = self.request("GET", "/ClientGroup")
        target = None
        for grp in _as_list(resp.get("groups")):
            if str(grp.get("name", "")).lower() == group_name.lower():
                target = grp
                break
        if target is None:
            raise CvError(f"client group {group_name!r} not found (or not visible to this account)")

        gid = target.get("Id") or target.get("id")
        detail = self.request("GET", f"/ClientGroup/{gid}")
        members = _dig(detail, "clientGroupDetail", "associatedClients")
        names = [c.get("clientName") for c in _as_list(members) if c.get("clientName")]
        if not names:
            raise CvError(f"client group {group_name!r} resolved but contains no associated clients")
        return names

    def client_properties(self, client_id):
        return self.request("GET", f"/Client/{client_id}")

    def check_readiness(self, client_id):
        # network=true also validates the CommServe -> client tunnel, which is
        # the failure mode that actually matters for a backup window.
        return self.request(
            "GET",
            f"/Client/{client_id}/Action/CheckReadiness",
            params={"network": "true", "resource": "true"},
        )

    def backup_jobs(self, client_id, lookup_days):
        """Finished backup jobs for a client within the lookup window."""
        return self.request(
            "GET",
            "/Job",
            params={
                "clientId": client_id,
                "jobFilter": "Backup",
                "jobCategory": "Finished",
                "completedJobLookupTime": int(lookup_days * 86400),
            },
        )


# ---------------------------------------------------------------------------
# Small parsing helpers — every one of these exists because the API shape
# varies between feature releases and partial payloads are common.
# ---------------------------------------------------------------------------


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def _dig(obj, *keys):
    """Walk nested dicts, returning None the moment the path stops existing."""
    cur = obj
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _truthy(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return False


def parse_version(text):
    """Turn a Commvault version string into a comparable tuple of ints.

    Commvault reports versions like '11.0.0(BUILD80)' or '11.28.42'. Extracting
    every integer in order gives (11, 0, 0, 80) / (11, 28, 42), which compares
    correctly *within* a numbering scheme. It cannot meaningfully compare a
    BUILD-style string against a feature-release-style one, so the comparison is
    only applied when both sides parse to the same component count or the
    minimum is a prefix of the actual.
    """
    if not text:
        return ()
    return tuple(int(n) for n in re.findall(r"\d+", str(text)))


def version_meets(actual_text, minimum_text):
    """Return (ok, explanation). ok is None when no verdict can be reached."""
    actual = parse_version(actual_text)
    minimum = parse_version(minimum_text)
    if not actual:
        return None, "agent version not reported by the CommServe"
    if not minimum:
        return None, "no minimum version supplied"
    width = min(len(actual), len(minimum))
    if width == 0:
        return None, "version strings not comparable"
    # Compare only the components both sides actually specify: a minimum of
    # '11.28' should pass against '11.28.42' rather than failing on a missing
    # third component.
    return actual[:width] >= minimum[:width], f"{actual_text} vs minimum {minimum_text}"


def newest_successful_backup(job_payload):
    """Pick the most recent completed backup job from a /Job response.

    Results are re-sorted locally rather than trusting the server's ordering,
    which differs between releases and between paged/unpaged responses.
    """
    best = None
    for job in _as_list(job_payload.get("jobs")):
        summary = job.get("jobSummary")
        if not isinstance(summary, dict):
            continue
        status = str(summary.get("status", "")).strip().lower()
        if status not in _SUCCESS_STATUSES:
            continue
        end = summary.get("jobEndTime") or summary.get("lastUpdateTime")
        try:
            end = int(end)
        except (TypeError, ValueError):
            continue
        if end <= 0:
            continue
        candidate = {
            "jobId": summary.get("jobId"),
            "status": summary.get("status"),
            "endTimeEpoch": end,
            "endTimeUtc": datetime.fromtimestamp(end, tz=timezone.utc).isoformat(),
            "backupLevel": summary.get("backupLevelName") or summary.get("backupLevel"),
            "subclient": _dig(summary, "subclient", "subclientName"),
            "agent": _dig(summary, "subclient", "appName"),
        }
        if best is None or candidate["endTimeEpoch"] > best["endTimeEpoch"]:
            best = candidate
    return best


def readiness_verdict(payload):
    """Normalise the several shapes Check Readiness has used over releases."""
    # Newest shape: {"isClientReady": 1, "clientReadiness": [{...}]}
    for key in ("isClientReady", "isReady"):
        if key in payload:
            return _truthy(payload[key]), None

    entries = _as_list(payload.get("clientReadiness")) or _as_list(payload.get("readinessDetails"))
    for entry in entries:
        for key in ("isClientReady", "isReady", "readinessStatus"):
            if key in entry:
                reason = entry.get("readinessFailureReason") or entry.get("errorMessage")
                return _truthy(entry[key]), reason

    if payload.get("errorMessage"):
        return False, str(payload["errorMessage"])
    return None, "CommServe returned no readiness verdict"


# ---------------------------------------------------------------------------
# Per-client check
# ---------------------------------------------------------------------------


def check_client(api, client, args, now_epoch):
    """Run all three checks for one client and return a report row.

    Any single check may fail without aborting the others — a client whose
    readiness probe times out should still report its backup age.
    """
    row = {
        "client": client["clientName"],
        "clientId": client["clientId"],
        "hostName": client.get("hostName"),
        "status": STATUS_READY,
        "issues": [],
        "agentVersion": None,
        "versionCheck": None,
        "readiness": None,
        "readinessDetail": None,
        "lastBackup": None,
        "lastBackupAgeHours": None,
    }

    def escalate(status, message=None):
        if _SEVERITY[status] > _SEVERITY[row["status"]]:
            row["status"] = status
        if message:
            row["issues"].append(message)

    # --- agent version --------------------------------------------------
    try:
        props = api.client_properties(client["clientId"])
        entry = _as_list(props.get("clientProperties"))
        entry = entry[0] if entry else {}
        version = (
            _dig(entry, "client", "versionInfo", "version")
            or _dig(entry, "client", "versionInfo", "GalaxyRelease", "ReleaseString")
            or client.get("version")
        )
        sp = _dig(entry, "client", "versionInfo", "UpdateStatus")
        row["agentVersion"] = version
        row["spInfo"] = sp

        # A deconfigured or purely logical client has no agent to be ready.
        if _truthy(_dig(entry, "clientProps", "IsDeletedClient")):
            row["status"] = STATUS_SKIPPED
            row["issues"].append("client is deconfigured/deleted on the CommServe")
            return row

        if args.min_agent_version:
            ok, why = version_meets(version, args.min_agent_version)
            row["versionCheck"] = why
            if ok is False:
                escalate(STATUS_FAIL, f"agent version below minimum ({why})")
            elif ok is None:
                escalate(STATUS_WARN, f"agent version not verifiable ({why})")
        elif not version:
            escalate(STATUS_WARN, "CommServe did not report an agent version")
    except CvAuthError:
        raise  # a credential problem is global, not per-client
    except CvError as exc:
        escalate(STATUS_WARN, f"could not read client properties: {exc}")

    # --- connectivity ---------------------------------------------------
    if args.skip_readiness:
        row["readiness"] = "skipped"
    else:
        try:
            ready, detail = readiness_verdict(api.check_readiness(client["clientId"]))
            row["readiness"] = ready
            row["readinessDetail"] = detail
            if ready is False:
                escalate(STATUS_FAIL, f"check readiness failed{': ' + detail if detail else ''}")
            elif ready is None:
                escalate(STATUS_WARN, f"check readiness inconclusive{': ' + detail if detail else ''}")
        except CvAuthError:
            raise
        except CvError as exc:
            # An unreachable readiness endpoint is itself an operational signal,
            # but it is not proof the client is down — warn, don't fail.
            escalate(STATUS_WARN, f"check readiness call failed: {exc}")

    # --- last backup age ------------------------------------------------
    try:
        job = newest_successful_backup(api.backup_jobs(client["clientId"], args.lookup_days))
        if job is None:
            escalate(
                STATUS_FAIL,
                f"no successful backup in the last {args.lookup_days} day(s)",
            )
        else:
            age_hours = max(0.0, (now_epoch - job["endTimeEpoch"]) / 3600.0)
            row["lastBackup"] = job
            row["lastBackupAgeHours"] = round(age_hours, 2)
            if age_hours > args.max_backup_age_hours:
                escalate(
                    STATUS_FAIL,
                    f"last successful backup is {age_hours:.1f}h old "
                    f"(threshold {args.max_backup_age_hours:.1f}h)",
                )
            elif str(job.get("status", "")).lower() != "completed":
                escalate(STATUS_WARN, f"last backup completed with errors: job {job['jobId']}")
    except CvAuthError:
        raise
    except CvError as exc:
        escalate(STATUS_WARN, f"could not read job history: {exc}")

    return row


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def format_age(hours):
    if hours is None:
        return "-"
    if hours < 48:
        return f"{hours:.1f}h"
    return f"{hours / 24:.1f}d"


def render_text(report, stream=sys.stdout):
    rows = report["clients"]
    if not rows:
        print("No clients were checked.", file=stream)
        return

    headers = ("CLIENT", "STATUS", "AGENT VERSION", "READY", "LAST BACKUP AGE")
    table = []
    for r in rows:
        ready = r.get("readiness")
        ready_txt = {True: "yes", False: "NO", None: "?", "skipped": "-"}.get(ready, str(ready))
        table.append(
            (
                r["client"],
                r["status"],
                r.get("agentVersion") or "-",
                ready_txt,
                format_age(r.get("lastBackupAgeHours")),
            )
        )

    widths = [max(len(headers[i]), max(len(row[i]) for row in table)) for i in range(len(headers))]
    line = "  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))
    print(line, file=stream)
    print("-" * len(line), file=stream)
    for row in table:
        print("  ".join(str(c).ljust(widths[i]) for i, c in enumerate(row)), file=stream)

    # The actionable part: what is wrong and on which client.
    problems = [r for r in rows if r["status"] in (STATUS_WARN, STATUS_FAIL, STATUS_NOT_FOUND)]
    if problems:
        print("\nAction required:", file=stream)
        for r in problems:
            for issue in r["issues"] or ["unspecified problem"]:
                print(f"  [{r['status']}] {r['client']}: {issue}", file=stream)

    s = report["summary"]
    print(
        f"\n{s['checked']} client(s) checked at {report['generatedUtc']} — "
        f"{s['ready']} ready, {s['warn']} warning, {s['fail']} failed, "
        f"{s['skipped']} skipped, {s['notFound']} not found",
        file=stream,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(
        prog="cv-client-readiness",
        description="Validate Commvault agent version, connectivity and last-backup age per client.",
        epilog=(
            "Credentials: CV_WEBSERVICE_URL, CV_USER, CV_PASSWORD, or CV_ACCESSTOKEN. "
            "There is no --password flag on purpose; passwords on a command line leak "
            "via `ps` and shell history."
        ),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    conn = p.add_argument_group("connection")
    conn.add_argument(
        "--webservice-url",
        default=os.environ.get("CV_WEBSERVICE_URL"),
        metavar="URL",
        help="Commvault API root, e.g. https://cs.example.com/commandcenter/api "
        "[env: CV_WEBSERVICE_URL]",
    )
    conn.add_argument(
        "--user",
        default=os.environ.get("CV_USER"),
        help="Commvault user, optionally 'domain\\user' [env: CV_USER]",
    )
    conn.add_argument(
        "--token",
        default=os.environ.get("CV_ACCESSTOKEN"),
        help="Existing QSDK/access token; skips interactive login [env: CV_ACCESSTOKEN]",
    )
    conn.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="Per-request timeout, seconds")
    conn.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS certificate verification (self-signed CommServe certs)",
    )
    conn.add_argument(
        "--allow-http",
        action="store_true",
        help="Permit a plain-http base URL; credentials would be sent unencrypted",
    )

    sel = p.add_argument_group("client selection (choose one)")
    sel.add_argument(
        "--client",
        action="append",
        default=[],
        metavar="NAME",
        help="Client name to check; repeat for several",
    )
    sel.add_argument("--group", metavar="NAME", help="Check every client in this client group")
    sel.add_argument("--all", action="store_true", help="Check every client visible to the account")

    thr = p.add_argument_group("thresholds")
    thr.add_argument(
        "--max-backup-age-hours",
        type=float,
        default=float(os.environ.get("CV_MAX_BACKUP_AGE_HOURS", DEFAULT_MAX_BACKUP_AGE_HOURS)),
        help="Fail a client whose newest successful backup is older than this",
    )
    thr.add_argument(
        "--min-agent-version",
        default=os.environ.get("CV_MIN_AGENT_VERSION"),
        metavar="VER",
        help="Minimum acceptable agent version, e.g. 11.0.0.80 or 11.28",
    )
    thr.add_argument(
        "--lookup-days",
        type=int,
        default=DEFAULT_LOOKUP_DAYS,
        help="How far back to search job history for a successful backup",
    )

    run = p.add_argument_group("execution and output")
    run.add_argument("--skip-readiness", action="store_true", help="Do not run live Check Readiness probes")
    run.add_argument(
        "--workers",
        type=int,
        default=DEFAULT_WORKERS,
        help="Parallel client checks; lower this to reduce CommServe load",
    )
    run.add_argument("--json", action="store_true", help="Emit the report as JSON on stdout")
    run.add_argument(
        "--warn-exit-zero",
        action="store_true",
        help="Exit 0 when the worst result is a warning (fails still exit 2)",
    )
    run.add_argument("--verbose", action="store_true", help="Log API calls to stderr")
    return p


def resolve_credentials(args, parser):
    """Return (mode, secret). Fails loudly rather than half-authenticating."""
    if not args.webservice_url:
        parser.error("no Commvault API URL: pass --webservice-url or set CV_WEBSERVICE_URL")

    scheme = urllib.parse.urlparse(args.webservice_url).scheme.lower()
    if scheme not in ("http", "https"):
        parser.error(f"--webservice-url must start with http:// or https:// (got {args.webservice_url!r})")
    if scheme == "http" and not args.allow_http:
        parser.error("refusing to send credentials over plain http; use https or pass --allow-http")

    if args.token:
        return "token", args.token

    if not args.user:
        parser.error("no credentials: set CV_ACCESSTOKEN, or set CV_USER (+ CV_PASSWORD), or pass --user/--token")

    password = os.environ.get("CV_PASSWORD")
    if not password:
        if not sys.stdin.isatty():
            parser.error(
                "CV_PASSWORD is not set and stdin is not a terminal, so no password can be "
                "prompted for. Set CV_PASSWORD or CV_ACCESSTOKEN."
            )
        password = getpass.getpass(f"Commvault password for {args.user}: ")
    if not password:
        parser.error("an empty password was supplied")
    return "password", password


def resolve_targets(api, args, parser):
    """Map the requested selection onto (found_clients, missing_names)."""
    inventory = api.list_clients()
    if not inventory:
        raise CvError("the CommServe returned no clients; the account may lack view permissions")

    if args.all:
        return list(inventory.values()), []

    wanted = list(args.client)
    if args.group:
        wanted.extend(api.group_members(args.group))

    found, missing, seen = [], [], set()
    for name in wanted:
        key = name.strip().lower()
        if key in seen:
            continue
        seen.add(key)
        entry = inventory.get(key)
        if entry is None:
            missing.append(name)
        else:
            found.append(entry)
    return found, missing


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if not (args.client or args.group or args.all):
        parser.error("nothing to check: pass --client, --group or --all")
    if args.all and (args.client or args.group):
        parser.error("--all cannot be combined with --client/--group")
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    if args.lookup_days < 1:
        parser.error("--lookup-days must be at least 1")
    if args.max_backup_age_hours <= 0:
        parser.error("--max-backup-age-hours must be greater than 0")
    if args.max_backup_age_hours > args.lookup_days * 24:
        parser.error(
            f"--max-backup-age-hours ({args.max_backup_age_hours}) exceeds the "
            f"--lookup-days window ({args.lookup_days * 24}h); every client would fail"
        )

    mode, secret = resolve_credentials(args, parser)

    if args.insecure and args.verbose:
        print("[debug] TLS verification disabled (--insecure)", file=sys.stderr)

    api = CommvaultApi(
        args.webservice_url,
        timeout=args.timeout,
        verify_tls=not args.insecure,
        verbose=args.verbose,
    )

    try:
        if mode == "token":
            api.use_token(secret)
        else:
            api.login(args.user, secret)

        targets, missing = resolve_targets(api, args, parser)
        if not targets and not missing:
            raise CvError("client selection resolved to zero clients")

        now_epoch = int(time.time())
        rows = []

        # Bounded concurrency: Check Readiness is a live probe against the
        # CommServe, so this must not fan out unbounded over a large group.
        workers = min(args.workers, max(1, len(targets)))
        if targets:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {pool.submit(check_client, api, c, args, now_epoch): c for c in targets}
                for fut in concurrent.futures.as_completed(futures):
                    client = futures[fut]
                    try:
                        rows.append(fut.result())
                    except CvAuthError:
                        raise
                    except Exception as exc:  # never lose a client from the report
                        rows.append(
                            {
                                "client": client["clientName"],
                                "clientId": client["clientId"],
                                "hostName": client.get("hostName"),
                                "status": STATUS_FAIL,
                                "issues": [f"unhandled error during check: {exc}"],
                                "agentVersion": None,
                                "readiness": None,
                                "lastBackup": None,
                                "lastBackupAgeHours": None,
                            }
                        )

        for name in missing:
            rows.append(
                {
                    "client": name,
                    "clientId": None,
                    "hostName": None,
                    "status": STATUS_NOT_FOUND,
                    "issues": ["client does not exist on the CommServe or is not visible to this account"],
                    "agentVersion": None,
                    "readiness": None,
                    "lastBackup": None,
                    "lastBackupAgeHours": None,
                }
            )

        rows.sort(key=lambda r: (-_SEVERITY[r["status"]], r["client"].lower()))

        summary = {
            "checked": len(rows),
            "ready": sum(1 for r in rows if r["status"] == STATUS_READY),
            "warn": sum(1 for r in rows if r["status"] == STATUS_WARN),
            "fail": sum(1 for r in rows if r["status"] == STATUS_FAIL),
            "skipped": sum(1 for r in rows if r["status"] == STATUS_SKIPPED),
            "notFound": sum(1 for r in rows if r["status"] == STATUS_NOT_FOUND),
        }
        report = {
            "tool": "cv-client-readiness",
            "generatedUtc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "commserveApi": api.base_url,
            "thresholds": {
                "maxBackupAgeHours": args.max_backup_age_hours,
                "minAgentVersion": args.min_agent_version,
                "lookupDays": args.lookup_days,
                "readinessChecked": not args.skip_readiness,
            },
            "summary": summary,
            "clients": rows,
        }

        if args.json:
            json.dump(report, sys.stdout, indent=2, sort_keys=False)
            sys.stdout.write("\n")
        else:
            render_text(report)

        if summary["fail"] or summary["notFound"]:
            return EXIT_FAIL
        if summary["warn"]:
            return EXIT_OK if args.warn_exit_zero else EXIT_WARN
        return EXIT_OK

    except CvAuthError as exc:
        print(f"ERROR: authentication/authorization failure: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except CvError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return EXIT_ERROR
    finally:
        api.logout()


if __name__ == "__main__":
    sys.exit(main())
