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
| `falcon policies` | Manage endpoint prevention and Real Time Response policies |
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

## Endpoint policies (`policies`) subcommands

`falcon policies` manages Falcon sensor prevention policies and Real Time Response
policies. It is separate from `falcon fcs policies`, which manages Falcon Cloud
Security policy rules.

| Subcommand | Description |
|------------|-------------|
| `policies prevention list\|get` | List prevention policies, or get them by ID |
| `policies prevention export` | Write a prevention policy to a YAML or JSON file |
| `policies prevention import` | Create a new prevention policy from an exported file |
| `policies response list\|get\|export\|import` | The same commands for Real Time Response policies |

`list` takes `--filter` (FQL), `--sort`, `--limit` (up to 5000) and `--offset`. `list` and `get`
take the standard `--output`, table and `--grep`/`--sort-by` flags. JSON output includes each
policy's full settings.

### Policy files

`export` selects a policy with `--id`, or with `--name` (case-insensitive) plus an optional
`--platform` when the name is used on more than one platform. The file is written to `--file`,
or to stdout. The format comes from `--format yaml|json`, then from the file extension, and
is YAML by default.

The file holds only portable settings. IDs, CIDs, timestamps, authors, enabled state, host
groups and IOA rule groups are left out, so the file can be kept in git and imported into any
tenant:

```yaml
apiVersion: falcon-cli/v1
kind: PreventionPolicy        # or ResponsePolicy
metadata:
  name: Baseline
  description: Org baseline
spec:
  platform: Windows           # Windows, Mac or Linux
  categories:
    - name: Cloud Machine Learning
      settings:
        - id: CloudAntiMalware
          name: Cloud Anti-malware
          value:
            detection: MODERATE
            prevention: CAUTIOUS
```

Setting values are copied exactly as the API returns them. The category and setting names
make the file easier to read and are not sent back on import.

### Importing

`import --file <path>` (or `--file -` for stdin) creates a new policy. Before any API call it
checks that `kind` matches the subcommand, `apiVersion` is `falcon-cli/v1`, the name and
platform are present, every setting has an ID and a value, and no setting ID appears twice.
It also rejects unknown fields.

Import never overwrites. If a policy of the same type already has that name on that platform
(case-insensitive), the command fails and creates nothing. Use `--name` to import under
another name. Use `--dry-run` to run every check, including the name check, without creating
the policy. Import does not enable the policy or assign host groups. An update mode for
existing policies is not available yet.

Required API scopes: `Prevention policies: Read` (list, get, export) and `Write` (import), or
`Response policies: Read` / `Write` for the `response` subcommands. Import also needs Read,
because it checks for an existing policy with the same name.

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

# Export a prevention policy and import it as a copy
falcon policies prevention export --name "Baseline" --platform Windows --file baseline.yaml
falcon policies prevention import --file baseline.yaml --name "Baseline (copy)"
```
