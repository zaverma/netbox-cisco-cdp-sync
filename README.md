# NetBox CDP Sync

**English** | [Українська](README.uk.md)

NetBox CDP Sync keeps cable records in NetBox up to date using Cisco Discovery Protocol (CDP) neighbor data. It polls network devices over SNMPv3, matches both ends of each link to interfaces in NetBox, and creates or updates the corresponding cable records.

> [!WARNING]
> The default configuration allows the script to replace manually created cables and delete stale cables labeled `auto-cdp`. Run with `--dry-run` and review the proposed changes before applying them.

## Features

- Select devices from the NetBox API by role and status.
- Poll multiple devices concurrently over SNMPv3.
- Match common Cisco interface abbreviations such as `Gi`, `Te`, `Po`, `Hu`, and `Twe` to their full names.
- Create missing cables, update existing ones, and replace connections when a neighbor moves to another port.
- Remove cables with a specific label when CDP no longer reports the link.
- Preview all changes with `--dry-run`.
- Run once or on a schedule, locally or with Docker Compose.

## Requirements

- Access to the NetBox API and a token that can read devices and interfaces. With the default settings, the token also needs permission to view, add, change, and delete cables.
- A primary IP address in NetBox for each device you want to poll.
- CDP enabled on those devices and SNMPv3 access from the host or container.
- Python 3.12+ for local runs, or Docker with Docker Compose.

The CDP `Device ID` must match the device name in NetBox. Matching ignores case and trailing dots. A short hostname such as `sw01` and a fully qualified name such as `sw01.example.com` are distinct.

## Quick start with Docker Compose

### 1. Configure the environment

Create `.env` from [the example](.env.example) if you don't already have one.

```bash
cp .env.example .env
```

Edit `.env` to set the NetBox URL, API token, and SNMPv3 credentials.

```env
NETBOX_URL=https://netbox.example.com
NETBOX_TOKEN=put_your_netbox_token_here
NETBOX_VERIFY_SSL=true
# Optional: custom CA certificate
# REQUESTS_CA_BUNDLE=/etc/ssl/certs/root_ca.crt
NETBOX_TIMEOUT=30

SNMPV3_USERNAME=snmpuser
SNMPV3_SECURITY_LEVEL=authPriv
SNMPV3_AUTH_PROTOCOL=SHA
SNMPV3_AUTH_PASSWORD=change_me
SNMPV3_PRIV_PROTOCOL=AES128
SNMPV3_PRIV_PASSWORD=change_me

LOG_LEVEL=INFO
```

Custom DNS resolution, custom CA certificates, and remote Syslog logging are optional and disabled by default in [docker-compose.yml](docker-compose.yml). Uncomment the relevant settings and replace the example values with your own. To use a custom CA certificate, uncomment both the certificate mount in `docker-compose.yml` and `REQUESTS_CA_BUNDLE` in `.env`. TLS certificate verification is enabled by default.

### 2. Preview the changes

Set the device roles, statuses, and cable options in [config.yaml](config.yaml). For a single preview, set `schedule.interval_hours` to `0`. The schedule also applies to `--dry-run`.

```bash
docker compose run --rm cdp-netbox-sync --config /app/config.yaml --dry-run
```

Check the proposed changes in the log and the `would_create`, `would_update`, and `would_delete` counters in the `Summary` line.

### 3. Start the service

Set `schedule.interval_hours` to the desired interval before starting the service. The supplied configuration uses `24` hours.

```bash
docker compose up -d --build
```

## Run locally

Create a virtual environment and install the dependencies.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Prepare `.env` and `config.yaml` as described above. If you use `REQUESTS_CA_BUNDLE`, set it to the certificate path on the local host. Load the variables into your shell and preview the changes.

```bash
set -a
source .env
set +a

python cdp_netbox_sync.py --config config.yaml --dry-run
```

After reviewing the preview, run the script without `--dry-run` to apply the changes.

```bash
python cdp_netbox_sync.py --config config.yaml
```

## Configuration

The repository includes the following settings in [config.yaml](config.yaml).

```yaml
schedule:
  interval_hours: 24

scan:
  device_roles:
    - switches
  max_concurrency: 10
  snmp_port: 161
  snmp_timeout: 3
  snmp_retries: 1
  device_statuses:
    - active

cable:
  status: connected
  label: auto-cdp
  overwrite_existing: true
  remove_stale: true
```

### `schedule`

The first cycle starts immediately. With `interval_hours: 24`, the script waits 24 hours after each cycle and reloads the configuration before the next one. Set `interval_hours` to `0`, leave it empty, or omit it to run once and exit.

### `scan`

| Setting | Description |
| --- | --- |
| `device_roles` | At least one NetBox role slug or exact role name. Matching ignores case. |
| `device_statuses` | NetBox status values to include. Use `[]` to include all statuses. |
| `max_concurrency` | Maximum number of devices to poll at the same time. |
| `snmp_port` | UDP port for SNMP requests. |
| `snmp_timeout` | SNMP request timeout in seconds. |
| `snmp_retries` | Number of retries for an SNMP request. |

### `cable`

| Setting | Description |
| --- | --- |
| `status` | Status to use when creating or updating a cable. If the API lists `active` instead of `connected`, the script can map `connected` to `active`. |
| `label` | Label to apply to cables. The script also uses this label to identify cables eligible for cleanup. |
| `overwrite_existing` | When `true`, update the status and label of matching cables and replace conflicting cables regardless of their label. |
| `remove_stale` | When `true`, delete cables with the configured label on successfully polled devices if their interface pair is missing from the links matched during this cycle. |

Both switches default to `true` and operate independently. To create missing cables only, set both to `false`.

> [!IMPORTANT]
> A successful SNMP poll can return no usable CDP neighbors. With `remove_stale` enabled, this can lead to deletions even if the device responded. Check the neighbor and interface matches in the dry run.

## Environment variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `NETBOX_URL` | Yes | - | Base URL of NetBox without a trailing `/api`. |
| `NETBOX_TOKEN` | Yes | - | NetBox API token. |
| `NETBOX_VERIFY_SSL` | No | `true` | Verify the NetBox server's TLS certificate. |
| `REQUESTS_CA_BUNDLE` | No | - | Path to a custom CA certificate bundle for Requests. |
| `NETBOX_TIMEOUT` | No | `30` | HTTP request timeout in seconds. |
| `SNMPV3_USERNAME` | Yes | - | SNMPv3 username. |
| `SNMPV3_SECURITY_LEVEL` | No | `authPriv` | `noAuthNoPriv`, `authNoPriv`, or `authPriv`. |
| `SNMPV3_AUTH_PROTOCOL` | No | `SHA` | `NONE`, `MD5`, `SHA`, or `SHA1`. |
| `SNMPV3_AUTH_PASSWORD` | Depends on mode | - | Required for `authNoPriv` and `authPriv`. |
| `SNMPV3_PRIV_PROTOCOL` | No | `AES128` | `NONE`, `DES`, `3DES`, `AES`, `AES128`, `AES192`, or `AES256`. |
| `SNMPV3_PRIV_PASSWORD` | Depends on mode | - | Required for `authPriv`. |
| `LOG_LEVEL` | No | `INFO` | Python logging level. |
| `CONFIG_FILE` | No | `/app/config.yaml` | Path to the YAML file when `--config` is omitted. |

## How synchronization works

1. The script loads all devices from NetBox. It applies the role and status filters to select devices to poll. Any device in the full list can match a neighbor.
2. It uses each selected device's primary IP address to read the interface and CDP tables over SNMPv3.
3. For each neighbor, it looks up the local interface, matches the CDP `Device ID` to a NetBox device, and locates the remote interface by its CDP `Port ID`.
4. If both interfaces are free, the script creates a cable with the configured status and label.
5. With `overwrite_existing` enabled, the script updates the status and label if the two interfaces already share a cable. If either interface connects elsewhere, the script deletes the conflicting cables before creating the new one.
6. After polling finishes, the script checks successfully polled devices for stale cables if `remove_stale` is enabled.

### When the script skips a link

- The device has no primary IP address or the SNMP poll failed.
- The neighbor or either interface is missing from NetBox.
- Both ends resolve to the same interface.
- An interface already has a cable and `overwrite_existing` is disabled.
- The script has already processed the pair or reserved either interface for another link in this cycle.

## Command-line options

```bash
python cdp_netbox_sync.py --config config.yaml
```

- `--config` specifies the path to the YAML configuration file.
- `--dry-run` logs proposed creations, updates, and deletions without changing NetBox.

## Before the first production run

1. Verify the primary IP addresses in NetBox.
2. Confirm that the role and status filters select the intended devices.
3. Run with `--dry-run` and review the proposed changes, especially deletions.
4. Check the `Summary` counters for SNMP errors and unmatched neighbors or interfaces.
5. Once the results match your network, run without `--dry-run`.

## Security

Keep `.env` out of version control. It contains the NetBox token and SNMP passwords. Commit only the template, `.env.example`, with placeholder values.
