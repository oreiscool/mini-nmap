# mini-nmap

A TCP port scanner CLI tool.

## Features

- Accepts an IP address or hostname as the scan target
- Supports single ports, comma-separated lists, and ranges (and combinations of all three)
- Scans concurrently using a worker pool (fixed at 50 workers)
- Reports four possible outcomes per port: open, closed, filtered, and unknown
- Clean summary report instead of per-port output

## Installation

```
git clone https://github.com/oreiscool/mini-nmap.git
cd mini-nmap
go build -o mini-nmap ./cmd
```

## Project Structure

```
.
├── cmd
│   └── main.go          # Entry point, CLI I/O (prompts, output formatting)
├── internal
│   ├── parser
│   │   └── parser.go    # Port spec parsing (single, list, range, combinations)
│   └── scanner
│       └── scanner.go   # TCP connection logic, worker pool
├── go.mod
└── LICENSE
```

## Usage

```
./mini-nmap
Input IP Address/Hostname: scanme.nmap.org
Input Port(s): 21,22,23,24-80
Scanning 45.33.32.156, port(s) 21,22,23,24-80 (50 workers)
---Scan Summary---
Open Ports:     22, 80
Filtered Ports: 53
Closed Ports:   57 port(s)
Scan completed in: 2.001269666s
```

## Notes

Default common ports (used when no ports are specified) are not yet implemented.

## License

MIT
