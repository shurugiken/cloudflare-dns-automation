# Cloudflare DNS Automation

## What it does

A Python command-line tool that manages a domain's DNS records via the **Cloudflare v4 REST API**. Records are declared in a YAML file, and the tool creates, updates, or skips them using the first match for each type and name.

Built as a homelab project to learn DNS automation, REST API interaction with Python, and the mechanics of email security records (SPF, DKIM, DMARC).

---

## Why This Exists

Managing DNS by hand in a web UI is error-prone and leaves no audit trail. A declarative file checked into version control gives you:

- **Repeatability**: A matching record is skipped when its type and name are unique.
- **History**: git shows every DNS change and who made it.
- **Speed**: onboarding a new domain takes seconds, not clicks.

This pattern mirrors how infrastructure teams use tools like Terraform or Ansible for cloud resources.

---

## Email Security Primer

The three records this tool manages are the foundation of email security. Hiring managers care whether you understand *why*, not just *what*.

### SPF (Sender Policy Framework)

An SPF record is a `TXT` record at the root of your domain (`@`) that lists every IP address or service allowed to send email on your behalf. Receiving mail servers check this record and reject (or flag) mail from unlisted sources.

```
v=spf1 include:_spf.example-mailprovider.com -all
```

- `include:` delegates to another domain's SPF list (e.g., your mail provider's)
- `-all` means "reject anything not explicitly listed" (hard fail)
- `~all` means "soft fail": flag but don't reject (useful during rollout)

### DKIM (DomainKeys Identified Mail)

DKIM adds a cryptographic signature to outbound emails. Your mail provider holds the private key and signs each message; the public key is published as a `TXT` record (or `CNAME` pointing to your provider's record) in DNS. Receiving servers verify the signature using that public key.

With Cloudflare, most providers give you a `CNAME` to point at their managed key. You never handle the raw key material.

```
mail._domainkey.example.com  CNAME  mail._domainkey.example-mailprovider.com
```

### DMARC (Domain-based Message Authentication, Reporting & Conformance)

DMARC ties SPF and DKIM together and tells receiving servers what to do when checks fail. It also enables **aggregate reports** (`rua`) sent to an address you control, so you can see who is sending email claiming to be your domain.

```
_dmarc.example.com  TXT  "v=DMARC1; p=reject; rua=mailto:dmarc-reports@example.com"
```

- `p=none`: monitor only, take no action (safe starting point)
- `p=quarantine`: send failures to spam
- `p=reject`: block failures outright (production goal)

**Correct deployment order:** SPF → DKIM → DMARC `p=none` → review reports → `p=reject`.

---

## How it works

The tool runs a single **reconcile loop**: it reads the declared desired state, asks Cloudflare for the current state, diffs the two per record, and only issues a write when something is actually out of sync. If managed fields still match, the next run skips records that have a unique type and name.

```mermaid
flowchart TD
    A["Load desired state<br/>(load_records_file → records.yaml)"] --> B["Fetch current records<br/>(fetch_existing_records → GET /zones/:id/dns_records, paginated)"]
    B --> C{"For each desired record<br/>(MX / TXT-SPF / CNAME-DKIM / TXT-DMARC)"}
    C --> D["Match on (type, name)<br/>find_matching_record"]
    D --> E{Match found?}
    E -->|No| F["CREATE record<br/>cf_post → POST dns_records"]
    E -->|Yes| G{"Fields differ?<br/>records_differ<br/>(content / ttl / proxied / priority)"}
    G -->|Yes| H["UPDATE record<br/>cf_put → PUT dns_records/:rid"]
    G -->|No| I["SKIP<br/>(already correct — no-op)"]
    F --> C
    H --> C
    I --> C
    C -->|All records processed| J["Print summary<br/>created / updated / skipped"]
```

### Step by step

1. **Read desired state.** `load_records_file()` parses and validates `records.yaml` (each record needs `type`, `name`, `content`; top level needs `zone_id` and a `records` list).
2. **Fetch current records.** `fetch_existing_records()` calls `GET /zones/{zone_id}/dns_records` and walks every page (`result_info.total_pages`) so the diff sees all records, not just the first page.
3. **Diff per record.** For each desired record, `find_matching_record()` looks for an existing record with the same `(type, name)`. `records_differ()` then compares only the fields this tool manages: `content`, `ttl` (Cloudflare's "Auto" is `1`), `proxied`, and `priority` (for `MX`/`SRV`/`URI`), ignoring server-managed fields like `id` and `modified_on`.
4. **Create / update / skip.** Based on the diff, `upsert_record()` returns one of three outcomes:
   - no match → **CREATE** via `cf_post()` (POST)
   - match but fields differ → **UPDATE** via `cf_put()` (Cloudflare replaces the record by ID with PUT, not PATCH)
   - match and identical → **SKIP** (the no-op path)
5. **Summarize.** The loop tallies `created` / `updated` / `skipped` and prints the totals. With `--dry-run`, steps 1 to 3 still run, but the POST/PUT calls in step 4 are skipped so you can preview the plan.

The email-security records flow through the same loop using their native Cloudflare types: **SPF** and **DMARC** are `TXT` records, **DKIM** is a `CNAME` to the provider's published key, and mail routing uses `MX` records (which carry a `priority`).

---

## Project Structure

```
cloudflare-dns-automation/
├── dns_manager.py        # Main script
├── records.example.yaml  # Declarative desired-state (copy to records.yaml)
├── .gitignore
└── README.md
```

---

## Prerequisites

- Python 3.9+
- A Cloudflare account with at least one domain (zone)
- A Cloudflare **API Token** with `Zone:DNS:Edit` permission for the target zone

Install both dependencies.

```bash
pip install pyyaml requests
```

---

## Configuration

### 1. Set your API token as an environment variable

The script reads the token from the environment. Export it in your shell.

```bash
export CLOUDFLARE_API_TOKEN="your-token-here"
```

Or create a `.env` file (excluded by `.gitignore`) and source it:

```bash
# .env  — NEVER commit this file
CLOUDFLARE_API_TOKEN=your-token-here
```

```bash
source .env  # or use `python-dotenv` if you prefer
```

### 2. Copy and edit the records file

```bash
cp records.example.yaml records.yaml
# Edit records.yaml with your real zone ID and desired records
```

Find your **Zone ID** in the Cloudflare dashboard under your domain's Overview tab (right sidebar).

---

## Usage

### Dry run (no changes made)

Always run with `--dry-run` first to preview what would change:

```bash
python dns_manager.py --records records.yaml --dry-run
```

### Apply changes

```bash
python dns_manager.py --records records.yaml
```

### Full usage

```
usage: dns_manager.py [-h] --records RECORDS [--dry-run] [--verbose]

options:
  -h, --help         show this help message and exit
  --records RECORDS  Path to the YAML records file
  --dry-run          Print planned changes without applying them
  --verbose          Print the record returned after a write
```

---

## Security Notes

- **API token scope:** Generate a token with *only* `Zone:DNS:Edit` on the specific zone. Never use your Global API Key.
- **Token storage:** The token lives in `CLOUDFLARE_API_TOKEN` only (not in code, not in YAML, not in git).
- **`.gitignore`** excludes `.env` and `records.yaml` (which may contain your real zone ID).
- Cloudflare tokens can be rotated in the dashboard at any time under **My Profile → API Tokens**.

---

## Current limitations

- Records are matched by type and name, and the first match wins. With two MX or TXT records on one name, such as SPF beside a verification record, the tool can overwrite the wrong one. Run `--dry-run` first.
- `--dry-run` still needs an API token and a connection, because it reads the live zone.
- Records you leave out of the YAML file stay in Cloudflare. The tool never deletes.
- A failed write prints an error but is left out of the totals, and the command can still exit with 0.

## What's next

- Stop before any change when a type and name shows up more than once in the file or in the live zone.
- Count failed writes in the totals and exit with an error code.

## Skills Demonstrated

| Area | What this project shows |
|---|---|
| DNS | SPF, DKIM, DMARC, MX (what they are and why they're ordered the way they are) |
| REST APIs | Authenticated reads, pagination, creates, and updates via `requests` |
| Python | Argparse, YAML parsing, error handling, clean module structure |
| Automation | Skips records whose managed fields already match |
| Security | Env-var-only secrets, least-privilege API tokens |
| IaC mindset | Declarative desired-state file, version-controllable configuration |
