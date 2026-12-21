[![CI status](https://img.shields.io/github/actions/workflow/status/amateja/acmepcap/python-test.yml)](https://github.com/amateja/acmepcap/actions/workflows/python-test.yml)
[![Coverage](https://img.shields.io/coveralls/amateja/acmepcap.svg)](https://coveralls.io/github/amateja/acmepcap)
[![PyPI version](https://img.shields.io/pypi/v/acmepcap)](https://pypi.python.org/pypi/acmepcap)
[![PyPI package format](https://img.shields.io/pypi/format/acmepcap)](https://pypi.python.org/pypi/acmepcap)
[![Supported Python versions](https://img.shields.io/pypi/pyversions/acmepcap)](https://pypi.python.org/pypi/acmepcap)
[![PyPI development status](https://img.shields.io/pypi/status/acmepcap)](https://pypi.python.org/pypi/acmepcap)
[![PyPI license](https://img.shields.io/pypi/l/acmepcap)](https://pypi.python.org/pypi/acmepcap)

# acmepcap

`acmepcap` converts `sipmsg.log` files from Oracle Communications Session Border
Controllers (formerly Acme Packet) into PCAP files. It helps SBC administrators
and support engineers inspect SIP signaling in Wireshark.

Originally inspired by [apktlog2pcap](https://github.com/iturrovia/apktlog2pcap/).

## Installation

```bash
pip install acmepcap
```

## Quick Start

Convert a log using the default UTC timezone:

```bash
acmepcap -f sipmsg.log -o output.pcap
```

Convert using the SBC's configured timezone:

```bash
acmepcap -f sipmsg.log -o output.pcap -t Europe/Warsaw
```

Compress the output and print a conversion summary:

```bash
acmepcap -f sipmsg.log -o output.pcap.gz -c -t Europe/Warsaw --summary
```

Run `acmepcap --help` to see all options:

```text
usage: acmepcap [-h] -f FILE [-c] -o OUTPUT [-t TIMEZONE] [--summary]

Acme Packet sipmsg.log to packet capture converter.

options:
  -h, --help            show this help message and exit
  -f FILE, --file FILE  sipmsg.log file
  -c, --compress        compress the output packet capture file
  -o OUTPUT, --output OUTPUT
                        output packet capture file
  -t TIMEZONE, --timezone TIMEZONE
                        SBC timezone as a tz database identifier (default:
                        UTC)
  --summary             print conversion summary to stderr
```

## Sensitive Data Warning

`sipmsg.log` files and generated PCAP files may expose phone numbers, SIP URIs,
IP addresses, authentication-related values, call metadata, and network
topology. They may also contain personal, customer, or regulated data. Treat
both input logs and converted captures as confidential support artifacts.

## Questions & Answers

### Why convert `sipmsg.log` to PCAP?

Large logs can contain SIP messages from many concurrent sessions. PCAP lets
you filter and follow those messages in Wireshark. If signaling was encrypted
on the wire, the SBC log can still provide the SIP messages for analysis.

### How do I obtain `sipmsg.log`?

The SBC creates this log when you enable one of the following:

- Debug mode: `notify sipd debug` (disable with `notify sipd nodebug`).
- Advanced Logging: see the Oracle Communications SBC Maintenance and
  Troubleshooting Guide.
- SIP logging: `notify sipd siplog` (disable with `notify sipd nosiplog`).

Download the log directly from the SBC or retrieve it from a bundle created
with `package-logfiles` or `package-crashfiles`.

### Which timezone should I use?

Use the [tz database](https://web.cs.ucla.edu/~eggert/tz/tz-link.htm) identifier
that matches the SBC timezone set with `timezone-set`. Use `show clock` to
check the SBC's local time. If you omit `--timezone`, `acmepcap` assumes UTC.
If that does not match the SBC's timezone, the capture timestamps may be wrong.

## Assumptions

- **Self-contained:** Use only the Python standard library at runtime. Tools such as
  [Scapy](https://github.com/secdev/scapy/) are not required.
- **Install or download:** Install the package or download the single-file
  script and run it directly with Python.
- **Wide support:** Support as many commonly available Python environments as
  practical.
- **Simple:** Provide a command-line interface only. Implement only the
  protocol features needed to convert `sipmsg.log` files to PCAP.
