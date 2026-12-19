# ggrt

A memory-safe, fast, observable routing stack written in Rust. It runs [AS4242423930](https://dn42.roggnet.com/) on dn42.

* **ggbgpd** - BGP daemon
* **ggsh** - shell for managing it

## Get Started

```bash
curl -L https://github.com/roggnet/ggrt/releases/latest/download/ggrt-x86_64-linux.tar.gz | tar xz --strip-components=1
cat > ggrt.conf <<'EOF'
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:17900
}
EOF
./ggbgpd --config ggrt.conf &
./ggsh show bgp summary
```

See the [docs](https://ggrt.roggnet.com/docs/) for configuration, policy and metrics.

## License

Apache 2.0.
