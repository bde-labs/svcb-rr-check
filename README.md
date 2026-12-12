A saved SVCB or HTTPS line can name an alias, or a service endpoint whose parameters contradict each other.

[![Checks](https://github.com/bde-labs/svcb-rr-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/svcb-rr-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-blue) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/svcb-rr-check svcb-rr-check samples/clean.txt
pipx install git+https://github.com/bde-labs/svcb-rr-check
python3 -B -m svcb_rr_check samples/clean.txt
```

The last command prints:

```text
endpoints 1
endpoint 1 cdn.invalid
verdict pass
```

## What it checks

The checker validates priorities, targets, key identities, duplicates, and supported parameter values. It reports alias and service endpoints, findings, and a verdict. It accepts one saved file or standard input using `-`. Use `--max-bytes` and `--max-lines` to lower the input limits.

## Scope and non-goals

The checker works offline. It does not query DNS, open sockets, encode wire data, or parse Encrypted ClientHello. Zone-file escapes are rejected. For example, `port="8004"` is `bad-port` because the value is not a decimal integer. Rejected errata 7871, 8787, and 8168 are not applied. RFC 5952 and RFC 4001 were not read, so IPv6 hints are checked only against the documented character and structural allowlist, not those standards.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.
