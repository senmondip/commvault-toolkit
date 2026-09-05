# commvault-toolkit

Reporting and audit scripts for Commvault backup environments.

The scripts query a CommServe through qcommand or the REST API and print job, storage policy, and client state as tables or CSV. Each takes a CommServe hostname and credentials, plus optional filters for client group, subclient, or date range. Output is read-only; nothing writes back to the CommServe.

## Scripts

| Script | Purpose |
| --- | --- |
| `cv-job-summary` | Summarise job outcomes by subclient via qcommand/REST. |
| `cv-storage-policy-audit` | Report copies, retention and dedup store association. |
| `cv-client-readiness` | Validate agent version, connectivity and last-backup age per client. |

## Requirements

- Commvault CommServe v11 or later, reachable over HTTPS (port 443) or the Web Console REST endpoint
- A CommCell user with view permissions on the clients, subclients and storage policies being reported on
- `qcommand` available on PATH for the qcommand code path, or REST credentials for the API code path
- Python 3.9+ with `requests`

## Usage

Set credentials in the environment:

```
export CV_HOST=commserve.example.com
export CV_USER=reporting
export CV_PASSWORD=...
```

Summarise the last seven days of jobs for one client group:

```
cv-job-summary --days 7 --client-group Production
```

Audit every storage policy and write CSV:

```
cv-storage-policy-audit --format csv > storage-policies.csv
```

Flag clients whose last successful backup is older than two days:

```
cv-client-readiness --max-backup-age 48h
```

Run any script with `--help` for the full option list.

The scripts are generalised from production data-protection work and contain no customer data or site specifics.
