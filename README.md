<p align="center">
  <img src="docs/banner.png" alt="server-topo banner" width="100%" />
</p>

# server-topo

A zero-dependency Linux server forensics & topology snapshotter built to **bridge the gap between importing server repositories into Google AI Studio and your live production server** for maximum integration.

When you import a GitHub repo into **Google AI Studio** (or any AI coding workspace), the model can see your source code—but it is blind to how your server actually runs: live ports, `systemd` services, compiled Nginx `proxy_pass` routes, Tailscale peers, and `.env` schemas. `server-topo` captures that live runtime ground truth into a sanitized, `gitleaks`-gated `SERVER_TOPOLOGY.md` and syncs it straight into your private repo.

## Targeted Use Cases

- **Google AI Studio Repo Integration:** Import your private server repo into Google AI Studio with `docs/topology/SERVER_TOPOLOGY.md` already committed—giving Gemini instant, accurate awareness of your live ports, reverse-proxy routes, services, and environment keys without manual copy-pasting.
- **Bridging Static Code & Live Infrastructure:** Eliminate hallucinated ports, mismatched Nginx prefixes, and broken API paths by grounding AI-generated frontend/backend changes in real server state.
- **One-Command Context Refresh:** Run `srvtopo scan --sync-repos /path/to/repo --push` after any server change so Google AI Studio always pulls the latest live topology on sync.
- **Zero-Secret AI Handoffs:** Built-in regex scrubbing and an automatic fail-closed `gitleaks` gate ensure secrets, tokens, and row data never leave your server.

## What It Maps
- **Host & Resources:** Kernel, IPs, uptime, memory (`free`), and top processes (`ps`).
- **Live Ports -> Systemd:** Joins `ss -tulpn` listening sockets directly to PIDs and `systemd` units.
- **Nginx Plumbing:** Parses compiled `nginx -T` upstreams, vhosts, static roots, and `proxy_pass` routes.
- **Git Repositories:** Inventories local repos (branch, `HEAD`, dirty count, top-level tree).
- **Env Schemas (Keys Only):** Extracts `.env` variable names from active services with zero secret values.
- **Tailscale Mesh:** Maps Tailscale peers with optional read-only SSH socket probing.

## Install
```bash
pipx install git+https://github.com/Kutloano-maekane/server-topo.git
```

## Usage
```bash
# Generate a sanitized snapshot and sync it to your private repo for Google AI Studio
srvtopo scan --scan-roots /opt /srv --sync-repos /path/to/private-repo --push

srvtopo open    # View latest SERVER_TOPOLOGY.md (q or Ctrl+C to exit)
srvtopo cat     # Print snapshot to stdout
srvtopo path    # Print snapshot file path
srvtopo dir     # Print output directory
srvtopo top     # Launch htop (falls back to top)
```

> **Security Note:** Never push `SERVER_TOPOLOGY.md` to a public repository. Even with secrets redacted, internal IPs, ports, and paths are reconnaissance data—sync topology outputs to **private** repositories only.
