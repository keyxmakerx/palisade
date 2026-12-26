# Two small systemd units pass CrowdSec's Local API on to Palisade's Docker network, and to nobody else.
# They run as a system user of their own, which can do nothing else.
getent passwd crowdsec-forward >/dev/null || sudo useradd --system --no-create-home --shell /usr/sbin/nologin crowdsec-forward
sudo tee /etc/systemd/system/crowdsec-for-docker.socket >/dev/null <<'EOF'
[Unit]
Description=CrowdSec's Local API, for Palisade's Docker network

[Socket]
ListenStream=@GATEWAY@:@PORT@
FreeBind=yes
IPAddressDeny=any
IPAddressAllow=@NETWORK@

[Install]
WantedBy=sockets.target
EOF
sudo tee /etc/systemd/system/crowdsec-for-docker.service >/dev/null <<'EOF'
[Unit]
Description=Pass CrowdSec's Local API on to Palisade's Docker network

[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:@PORT@
# No DynamicUser= or other option that sets NoNewPrivileges: SELinux then refuses the way to CrowdSec.
User=crowdsec-forward
CapabilityBoundingSet=
IPAddressDeny=any
IPAddressAllow=localhost
EOF
# SELinux (Rocky, Fedora and others) lets systemd's own forwarder open and reach ports only with these on.
if [ -e /sys/fs/selinux/enforce ]; then sudo setsebool -P systemd_socket_proxyd_bind_any=1 systemd_socket_proxyd_connect_any=1; fi
sudo systemctl daemon-reload
sudo systemctl stop crowdsec-for-docker.socket crowdsec-for-docker.service 2>/dev/null
sudo systemctl enable --now crowdsec-for-docker.socket
