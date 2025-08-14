# TLS VPN Server

Implementation of tls-vpn server [https://github.com/monova-tech/tls-vpn/](https://github.com/monova-tech/tls-vpn/).


## Setup tunnel and nat

```bash
# Enable ipv4 ip forwarding
sudo sysctl -w net.ipv4.ip_forward=1

# Setup tun
sudo ip tuntap add dev tun0 mode tun
sudo ip link set dev tun0 up
sudo ip addr add 10.0.0.1/24 dev tun0

# Setup nat
sudo nft add table ip nat
sudo nft add chain ip nat postrouting { type nat hook postrouting priority 100 \; }
sudo nft add rule ip nat postrouting oifname "wlp2s0" masquerade # Replace interfacename wlp2s0 with actual interface.
```

## Running server

```bash
cargo build --release && sudo ./target/release/tls-vpn-server
```
