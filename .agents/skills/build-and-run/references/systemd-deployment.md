<systemd_deployment>
Production deployment uses two systemd units (documented in `readme.md`). Replace the secret in
`ExecStart` — do not commit real passwords to the repo.

Remote server unit — `/etc/systemd/system/xor-proxy.service`:

```ini
[Unit]
Description=Remote XOR Proxy Server (Data Obfuscation)
After=network.target

[Service]
Type=simple
ExecStart=/home/ubuntu/proxy_server -k superpassword
User=ubuntu
Group=ubuntu
Restart=always
RestartSec=5s
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Local client unit — `/etc/systemd/system/http-proxy-client.service`:

```ini
[Unit]
Description=Local HTTP Proxy Client (XOR tunnel)
After=network.target

[Service]
Type=simple
ExecStart=/home/ubuntu/proxy_client -k superpassword -s <REMOTE_IP> -p 7000
User=ubuntu
Group=ubuntu
Restart=always
RestartSec=5s
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Activation steps (run on each machine, server first):

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now xor-proxy.service        # remote machine
sudo systemctl enable --now http-proxy-client.service # local machine

# Verify:
sudo systemctl status xor-proxy.service
sudo journalctl -u xor-proxy.service -f -n 100
sudo journalctl -u http-proxy-client.service -f -n 100
```

Notes:
- `readme.md` contains duplicated `[Service]`/`Restart` lines in its example units; harmless but
  the units above are the cleaned-up canonical form.
- The client must be able to reach the server's listen port (open it in the firewall /
  security group).
- If the remote server runs on a different machine, remember client and server must share the
  same `-k` secret and `-x` XOR byte (defaults: `P@ssw0rd` and `0xAB` — change both).
</systemd_deployment>
