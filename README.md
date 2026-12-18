# server-topo

A zero-dependency Linux server forensics & topology snapshotter that generates sanitized, LLM-ready `SERVER_TOPOLOGY.md` and `SERVER_TOPOLOGY.json` files.

## Features
- **Host & Resources:** Kernel, IPs, uptime, memory (`free`), disk (`df`), and top processes (`ps`).
- **Live Ports -> Systemd:** Joins `ss -tulpn` sockets to PIDs and `systemd` units.
- **Nginx Plumbing:** Parses compiled `nginx -T` upstreams, vhosts, static roots, and `proxy_pass` routes.
- **Git & APIs:** Inventories local repos (branch, HEAD, dirty count, top-level tree) and Express/FastAPI routes.
- **Data & Env Schemas:** Extracts JSON top-level keys, SQLite table/column schemas (zero row data), and `.env` key names only.
- **Tailscale Mesh:** Maps peers with optional read-only SSH socket probing.
- **Fail-Closed Security:** Built-in regex secret scrubber + `gitleaks` gate before syncing.

## Install
    pipx install git+https://github.com/YOUR_USERNAME/server-topo.git

## Usage
    srvtopo scan --out-dir ./docs/topology --scan-roots /opt /srv
    srvtopo open    # View latest snapshot (q or Ctrl+C to exit)
    srvtopo cat     # Print snapshot to stdout
    srvtopo path    # Print snapshot file path
    srvtopo dir     # Print snapshot directory
    srvtopo top     # Launch htop (falls back to top)

> **Security Note:** Never push `SERVER_TOPOLOGY.md` to a public repo. Sync topology snapshots to **private** repositories only.
