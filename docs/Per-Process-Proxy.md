# Per-Process Proxy

In **TUN mode**, Veloce Desktop can route by process. Configure it under **Routing**:

| Mode | Behavior |
| --- | --- |
| All | Every process goes through the tunnel |
| Exclude | Listed processes go direct, everything else through the tunnel |
| Only | Only listed processes go through the tunnel |

Enter executable names, one per line — for example `firefox.exe` on Windows. Split tunneling
uses executable names in TUN mode, and platform process identification can vary, so verify the
result for the programs you care about.

In System Proxy mode there is no per-process routing: coverage depends on whether each program
honors the system proxy settings. A desktop that ignores GSettings needs TUN or a manually
configured local proxy (default local port `12334`).
