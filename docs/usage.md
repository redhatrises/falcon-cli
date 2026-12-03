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
| `falcon auth cids` | List Flight Control (MSSP) child CIDs visible to the API client |
| `falcon fcs` | Manage Falcon Cloud Security resources |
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

## Global Flags

```
      --config string          Path to config file (default "~/.falcon/config.yaml")
      --profile string         Named credential profile to use
      --cloud string           Falcon cloud region (auto-discovered by default)
      --cid string             CrowdStrike Customer ID
      --client-id string       OAuth2 Client ID (overrides config)
      --client-secret string   OAuth2 Client Secret (overrides config)
      --member-cid string      Flight Control (MSSP) child CID to act on (see `falcon auth cids`)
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

## Falcon Flight Control (MSSP)

With an API client created in a Flight Control parent CID, you can run any
command against a child CID by passing its CID as the member CID:

```bash
# List the child CIDs this API client can access
falcon auth cids

# Run a command against one child CID
falcon fcs assets list --member-cid <CHILD_CID>

# Or set it once for the shell session
export FALCON_MEMBER_CID=<CHILD_CID>
```

`falcon auth cids` requires the **Flight Control: Read** scope. It always
authenticates as the parent CID, so it still works when the configured member
CID is wrong. It supports `--filter` (FQL, field `cid`), `--sort`, `--output`
(`table`, `json`, `jsonl`, `toon`), and the client-side `--grep`, `--sort-by`,
and `--columns` flags.

The member CID is normalized before use: it is lowercased and the two-character
checksum suffix the Falcon console shows (for example `...cdef-1a`) is removed,
so you can paste a CID exactly as copied. If a command fails with HTTP 401 or
403 while a member CID is set, the error suggests running `falcon auth cids` to
check that the CID is one this API client can access.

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
```
