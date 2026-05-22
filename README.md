# BTWF

`btwf.py` is a WHAD-powered Bluetooth reconnaissance and stress-testing script that:

- scans BLE advertisements through `uart0`
- runs classic Bluetooth discovery through `hci0`
- writes HCI traffic and Ubertooth captures
- performs targeted GATT crawls
- records discoveries in SQLite
- supports an interactive command console for live control

This README documents the current script behavior, required environment, storage layout, and operational commands.

## Requirements

- Linux environment with Bluetooth tooling installed
- Python 3
- `whad` installed in `/home/clay/whad-venv`
- Working WHAD interface alias: `uart0`
- Working HCI adapter: `hci0`
- `btmon`
- `bluetoothctl`
- `sdptool`
- `ubertooth-btle`
- `sudo` access for the radio tools

The script was written and validated with the following assumptions:

- WHAD interface: `uart0`
- capture root: `/mnt/mypassport/captures/warfare`
- classic adapter: `hci0`

## Important Device Rule

Do not substitute `/dev/ttyACM0` for WHAD operations. The script expects the WHAD alias `uart0`.

## Runtime Layout

The script creates and uses these paths under the base capture directory:

- `pcaps/`
- `gatt_dumps/`
- `logs/`

It also creates the SQLite database:

- `warfare.db`

Default capture root:

- `/mnt/mypassport/captures/warfare`

## What The Script Does

### BLE Reconnaissance

- scans BLE advertisements continuously
- stores advertising and scan-response payloads separately
- tracks RSSI history per device
- detects likely platforms from advertisement payloads
- merges names from advertisement data, scan responses, classic info, and GATT Device Name
- stores raw payloads and metadata in SQLite

### Classic Bluetooth Discovery

- periodically runs a classic Bluetooth scan through `bluetoothctl`
- performs SDP XML fetches for discovered classic devices
- stores classic-device results in SQLite

### GATT Crawling

- selects strong nearby targets that have not been crawled yet
- attempts a deeper GATT connection and service walk
- writes a JSON dump for each successful crawl
- persists the service data into the database

### Capture Subprocesses

- starts `btmon` capture on the configured HCI adapter
- starts `ubertooth-btle` capture when the script begins
- restarts those subprocesses if they die

### Stress Mode

- provides a stress-test mode that cycles Apple proximity payloads
- yields the radio from the recon loop while the stress worker is active

## Database Schema

The script creates or updates these tables in `warfare.db`:

- `devices`
- `gatt_services`
- `classic_devices`

### `devices`

Stores BLE sightings, RSSI averages, platform guesses, metadata, raw advertisement payloads, and RSSI history stats.

### `device_events`

Append-only BLE history for every sighting with timestamp, RSSI, platform, metadata, payload split, and source.

### `gatt_services`

Stores serialized GATT service dumps keyed by device MAC and service UUID.

### `gatt_characteristics`

Stores per-characteristic GATT rows, including handle, properties, value, and JSON detail.

### `gatt_descriptors`

Stores per-descriptor GATT rows, including handle, value, and JSON detail.

### `classic_devices`

Stores classic Bluetooth discovery results and SDP XML.

### `classic_device_events`

Append-only classic discovery history with parsed `bluetoothctl info` metadata and SDP XML.

### Discovery Priority

The script prefers, in order:

- complete local names from advertisements or scan responses
- classic `bluetoothctl info` names
- GATT Device Name characteristic `0x2A00`
- shorter or partial names when that is all that is available

## Command Line

The script accepts these options:

- `--path`: base capture directory
- `--interface`: WHAD interface alias
- `--hci`: classic Bluetooth adapter

Examples:

```bash
/home/clay/whad-venv/bin/python3 /home/clay/btwf.py
sudo -n /home/clay/whad-venv/bin/python3 /home/clay/btwf.py
sudo -n /home/clay/whad-venv/bin/python3 /home/clay/btwf.py --path /mnt/mypassport/captures/warfare --interface uart0 --hci hci0
```

## Interactive Commands

When started in a terminal, the script exposes these commands:

- `help`
- `status`
- `list`
- `stress`
- `stop`
- `reset`
- `exit`

### `help`

Prints the available command list.

### `status`

Shows:

- total discovered devices
- active devices by RSSI threshold
- database counts
- event-table counts
- current radio owner
- active subprocess count
- stress mode state
- free disk space at the capture root

### `list`

Prints the top 20 devices sorted by RSSI.

### `stress`

Starts the Apple proximity payload stress worker.

### `stop`

Stops the stress worker.

### `reset`

Resets both radios:

- WHAD interface via `whadup uart0`
- HCI adapter via `hciconfig reset` and `hciconfig piscan`

### `exit`

Requests shutdown and terminates the process.

## Output Files

The script writes these artifacts:

- `pcaps/hci0_YYYYMMDD_HHMMSS.pcap`
- `pcaps/ubertooth_YYYYMMDD_HHMMSS.pcapng`
- `gatt_dumps/<mac>.json`
- `logs/btmon_<adapter>_YYYYMMDD_HHMMSS.log`
- `logs/ubertooth_YYYYMMDD_HHMMSS.log`
- `warfare.db`

## Operational Notes

- The script expects sudo access for Bluetooth tooling.
- The capture root should be writable before startup.
- The WHAD device can be preempted by stress mode and then returned to recon mode.
- Classic scanning uses `bluetoothctl scan on` and turns scanning back off after the device query.
- BLE database writes are buffered and flushed in batches to reduce SQLite churn.
- The script persists BLE event history, classic event history, and GATT data in both JSON files and SQLite.

## Troubleshooting

### `ModuleNotFoundError: No module named 'whad'`

Run it with the virtualenv Python:

```bash
/home/clay/whad-venv/bin/python3 /home/clay/btwf.py
```

### No capture files are being written

Check:

- the base path exists
- the base path is writable
- `btmon` and `ubertooth-btle` are installed
- `sudo` access is available

### Classic scan is empty or sticky

The script uses `bluetoothctl` and explicitly turns scanning off again, but the adapter may still need a manual reset:

```bash
sudo hciconfig hci0 reset
sudo hciconfig hci0 piscan
```

### WHAD device not responding

Try:

```bash
whadup uart0
```

Then rerun the script.

### GATT crawl keeps failing

The script retries failed GATT connections and skips blacklisted unstable devices. If failures persist, verify that the target is actually in range and that the WHAD radio can still connect after scan load.

## File Location

This README is intended to live beside `btwf.py` at:

- `/home/clay/README.md`