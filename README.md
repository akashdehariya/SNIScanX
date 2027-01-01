# SUBSCAN

Ultra-fast, standalone subdomain scanner written in **C** using non-blocking **raw UDP DNS** (`poll()`), wildcard detection, and optional **HTTP/HTTPS + TLS/SNI/ALPN** probing via OpenSSL.

Zero GitHub updaters, zero bloat, instant startup.

## Build

```bash
make
```

## Usage

### Interactive Mode (simple)
```bash
./subscan
```

### CLI Mode
```bash
# Quick scan (built-in 511 common subdomains)
./subscan example.com

# Custom wordlist + higher concurrency + live HTTP/TLS probe + save output
./subscan example.com -w subdomains.txt -c 500 -p -o found.txt

# Quiet output for piping
./subscan example.com -q | tee subs.txt
```

## Options

| Flag | Description |
|------|-------------|
| `-w <file>` | Custom wordlist (default: built-in list) |
| `-c <num>` | Concurrent in-flight DNS queries (default: `250`, max: `2048`) |
| `-t <ms>` | DNS timeout per attempt in ms (default: `1200`) |
| `-R <num>` | Retries per subdomain across resolvers (default: `2`) |
| `-r <ip,ip>` | Custom IPv4 DNS resolvers (comma-separated) |
| `-p, --probe` | Probe found hosts (HTTPS/HTTP status, TLS version, ALPN, Server, latency) |
| `-o <file>` | Save discovered subdomains to file |
| `-W` | Disable wildcard DNS filtering |
| `-q, --quiet` | Print only discovered subdomain names |
| `--no-color` | Disable ANSI colors |
| `-h, --help` | Show help |

### Using the included wordlist
```bash
./subscan example.com -w wordlists/subdomains.txt -c 500 -p -o found.txt
```
