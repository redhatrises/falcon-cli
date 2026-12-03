# Command Reference

## Synopsis

```
falcon <command> <subcommand> [flags]
```

## Commands

| Command | Description |
|---------|-------------|
| `falcon auth` | Authenticate with the CrowdStrike Falcon API |
| `falcon auth config` | Configure API credentials |
| `falcon fcs` | Manage Falcon Cloud Security resources |
| `falcon rtr` | Run Real Time Response commands on hosts |
| `falcon version` | Display the CLI version |

## Falcon Cloud Security (`fcs`) subcommands

| Subcommand | Description |
|------------|-------------|
| `fcs assets list` | List cloud assets |
| `fcs risks list` | List cloud security risks |
| `fcs iom list` | List Indicators of Misconfiguration |
| `fcs compliance frameworks` | List compliance frameworks |
| `fcs compliance rules` | List compliance rules |
| `fcs groups list\|create\|update\|delete` | Manage cloud groups |
| `fcs suppression list\|create\|delete` | Manage suppression rules |
| `fcs kubernetes clusters\|containers\|images` | View Kubernetes resources |
| `fcs vulnerabilities list` | List vulnerabilities |
| `fcs iac list` | List IaC scan results |
| `fcs doctor` | Check API client permissions |

## Real Time Response (`rtr`) subcommands

| Subcommand | Description |
|------------|-------------|
| `rtr run` | Run an RTR command on one or more hosts through a batch session |
| `rtr sessions list` | List the RTR sessions created by this API client |

`rtr run` selects hosts with `--host <device-id>` (repeat or comma-separate) or
with an FQL host filter, `--filter`. The first word of `--command` is the RTR base
command. `--level` selects the RTR permission level and the batch endpoint that
is called. The command must be allowed at that level:

| `--level` | Endpoint | Required API scope | Example commands |
|-----------|----------|--------------------|------------------|
| `read-only` (default) | `batch-command` | Real Time Response: Read | `ls`, `ps`, `netstat`, `reg query`, `cat` |
| `active-responder` | `batch-active-responder-command` | Real Time Response: Write | `kill`, `rm`, `cp`, `reg set`, `runscript -CloudFile` |
| `admin` | `batch-admin-command` | Real Time Response (Admin): Write | `put`, `run`, `runscript -Raw` |

`--filter` also needs the **Hosts: Read** scope. Run `falcon rtr run --help` for the
full list of commands at each level. `get` (file retrieval) is not supported yet.

RTR commands change state on endpoints. When a run targets more than one host, or
uses `--filter`, the CLI prints the number of matched hosts to stderr and asks
for confirmation. Pass `--yes` (`-y`) to skip the prompt. `--yes` is required when
the terminal cannot prompt, for example in CI or when `FALCON_DISABLE_PROMPT=true`.

Other `rtr run` flags:

```
      --timeout duration   How long the RTR cloud waits for hosts to answer each request, 1s to 5m (default 30s)
      --queue-offline      Queue the session and command for hosts that are offline
      --output string      table (default), json, jsonl, or toon
```

Table output shows one row per host (`DEVICE_ID`, `HOSTNAME`, `STATUS`, `STDOUT`,
`STDERR`), with output collapsed onto one line and truncated. Use `--no-truncate`,
or `--output json`/`jsonl`, for the full stdout and stderr. `STATUS` is
`complete`, `incomplete` (the host did not finish within `--timeout`), `queued`
(offline host, with `--queue-offline`), or `error`. The command exits non-zero when
it fails on every host.

## Global Flags

```
      --config string          Path to config file (default "~/.falcon/config.yaml")
      --profile string         Named credential profile to use
      --cloud string           Falcon cloud region (auto-discovered by default)
      --cid string             CrowdStrike Customer ID
      --client-id string       OAuth2 Client ID (overrides config)
      --client-secret string   OAuth2 Client Secret (overrides config)
      --member-cid string      Member CID for MSSP/flight-control
      --base-url string        Override the API base URL
      --verbose                Enable verbose output
```

## Pagination

List commands return one page by default. Use `--limit` for the page size and `--offset` for where it starts, or pass `--all` to fetch every page:

```bash
# First 100 assets
falcon fcs assets list

# Assets 100-199
falcon fcs assets list --offset 100

# Every asset, then grep and sort across all of them
falcon fcs assets list --all --grep kubernetes --sort-by region
```

With `--all`:

- `--limit` sets the page size of each request. If you leave it out, the CLI uses the largest page the API accepts. A `--limit` above that maximum is lowered to it.
- `--offset` is not allowed.
- The CLI fetches the full details for the matching IDs in batches of 100, with up to 4 requests at a time.
- Client-side `--grep` and `--sort-by` apply to the combined results of every page.
- The container security endpoints (`kubernetes clusters`, `kubernetes containers`, `kubernetes images`, `kubernetes detections`, `vulnerabilities list`) cannot page past 10,000 results. If more results match, the CLI prints the first 10,000 and a warning on stderr. Narrow `--filter` to see the rest.

`--all` is available on these commands:

| Command | Paging | Max page size |
|---------|--------|---------------|
| `fcs assets list` | `after` token | 1000 |
| `fcs iom list` | `after` token | 1000 |
| `fcs risks list` | offset | 1000 |
| `fcs policies rules list` | offset | 500 |
| `fcs compliance controls list` | offset | 500 |
| `fcs registration aws list` | offset | 500 |
| `fcs suppression list` | offset | 50 |
| `fcs groups list` | offset | 100 |
| `fcs iac list` | offset | 100 |
| `fcs kubernetes clusters` | offset | 200 |
| `fcs kubernetes containers` | offset | 200 |
| `fcs kubernetes images` | offset | 100 |
| `fcs kubernetes detections` | offset | 100 |
| `fcs vulnerabilities list` | offset | 100 |

### Retries

The CLI retries a request that gets HTTP 429 (rate limited), a 5xx error, or a network error, up to 3 attempts in total. It waits about 1 second before the first retry and longer before each later one, up to 10 seconds. On a 429 it waits for the time the API gives in `X-RateLimit-RetryAfter`, also up to 10 seconds. Each request, with its retries, times out after 30 seconds. If the last attempt still fails, the command reports the error.

## Authentication

The CLI uses CrowdStrike API credentials (OAuth2 client ID and secret). Configure them interactively:

```bash
falcon auth config
```

Or pass them directly:

```bash
falcon auth config --client-id <YOUR_CLIENT_ID> --client-secret <YOUR_CLIENT_SECRET>
```

Credentials are stored in `~/.falcon/config.yaml`. You can also use environment variables:

```bash
export FALCON_CLIENT_ID=<YOUR_CLIENT_ID>
export FALCON_CLIENT_SECRET=<YOUR_CLIENT_SECRET>
```

## Examples

```bash
# Configure credentials interactively
falcon auth config

# Configure credentials directly
falcon auth config --client-id <ID> --client-secret <SECRET>

# List cloud assets
falcon fcs assets list

# View cloud security risks
falcon fcs risks list

# List Kubernetes clusters
falcon fcs kubernetes clusters

# Check compliance frameworks
falcon fcs compliance frameworks

# Check API client permissions
falcon fcs doctor

# Run a read-only RTR command on one host
falcon rtr run --host <device-id> --command "ls C:\Windows\Temp"

# Run an RTR command on every host that matches a filter, without a prompt
falcon rtr run --filter "platform_name:'Windows'" --command "netstat" --yes --output json
```
