"""Validate one saved file of SVCB or HTTPS presentation lines."""

import re
import sys

ORDER = ('bad-line', 'bad-priority', 'bad-target', 'bad-key', 'duplicate-key',
         'invalid-key', 'empty-value', 'bad-alpn', 'bad-no-default-alpn',
         'missing-alpn', 'bad-port', 'bad-ipv4', 'bad-ipv6', 'bad-mandatory',
         'alias-params', 'alias-unavailable', 'reserved-ech', 'private-key',
         'unknown-key', 'ignored-service-mode')
NAMES = ('mandatory', 'alpn', 'no-default-alpn', 'port', 'ipv4hint', 'ech', 'ipv6hint')
LINE = re.compile(r'[ A-Za-z0-9\t.,=:/+_~"-]*\Z')
NUMBER = re.compile(r'(?:0|[1-9][0-9]{0,4})\Z')
KEY_NUMBER = re.compile(r'key(0|[1-9][0-9]{0,4})\Z')
KEY_NAME = re.compile(r'[a-z0-9-]{1,63}\Z')
LABEL = re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')
ALPN = re.compile(r'[A-Za-z0-9./_+-]{1,255}\Z')
IPV6 = re.compile(r'[0-9a-fA-F:.]{2,45}\Z')
OCTET = re.compile(r'(?:0|[1-9][0-9]{0,2})\Z')


def number(value: str) -> bool:
    return bool(NUMBER.fullmatch(value)) and int(value) <= 65535


def key_identity(token: str) -> 'int | str | None':
    match = KEY_NUMBER.fullmatch(token)
    if match:
        value = int(match.group(1))
        return value if value <= 65535 else None
    if not KEY_NAME.fullmatch(token):
        return None
    return NAMES.index(token) if token in NAMES else token


def target_ok(target: str) -> bool:
    if target == '.':
        return True
    name = target[:-1] if target.endswith('.') else target
    return len(target) <= 253 and bool(name) and all(LABEL.fullmatch(x) for x in name.split('.'))


def ipv4(value: str) -> bool:
    parts = value.split('.')
    return len(parts) == 4 and all(OCTET.fullmatch(p) and int(p) <= 255 for p in parts)


def ipv6(value: str) -> bool:
    if not IPV6.fullmatch(value) or ':' not in value or ':::' in value or value.count('::') > 1:
        return False
    if '.' in value:
        prefix, tail = value.rsplit(':', 1)
        return '.' not in prefix and ipv4(tail)
    return True


def record(line: str, line_no: int) -> 'tuple[tuple[int, str, int] | None, list[tuple[str, str]]]':
    findings = []
    def add(code: str, suffix: str = '') -> None:
        level = 'warning' if code == 'alias-params' else ('info' if code in ORDER[15:] else 'error')
        findings.append((code, 'line {} {} {}{}\n'.format(line_no, level, code, ' ' + suffix if suffix else '')))
    def stop(code: str) -> 'tuple[None, list[tuple[str, str]]]':
        add(code)
        return None, findings
    if len(line) > 1024 or not LINE.fullmatch(line):
        return stop('bad-line')
    tokens = re.split(r'[ \t]+', line.strip(' \t'))
    if tokens[0] in ('SVCB', 'HTTPS'):
        tokens = tokens[1:]
    params = tokens[2:]
    if any(len(p.partition('=')[2]) > 255 for p in params):
        return stop('bad-line')
    if not tokens or not number(tokens[0]):
        return stop('bad-priority')
    priority = int(tokens[0])
    if len(params) > 32 or any(p == 'key7=' for p in params):
        return stop('bad-line')
    if len(tokens) < 2 or not target_ok(tokens[1]):
        return stop('bad-target')
    target = tokens[1] if tokens[1] == '.' else tokens[1].rstrip('.')
    alias = priority == 0
    if alias and params:
        add('alias-params')
    if alias and target == '.':
        add('alias-unavailable')
    seen = set()
    parsed = []
    for param in params:
        token, sep, value = param.partition('=')
        identity = key_identity(token)
        if identity is None:
            add('bad-key')
            continue
        duplicate = identity in seen
        if duplicate:
            add('duplicate-key', token)
        seen.add(identity)
        if identity == 65535:
            add('invalid-key')
        if not duplicate:
            parsed.append((identity, token, value))
    if not alias:
        for identity, token, value in parsed:
            if identity in (0, 1, 3, 4, 6) and not value:
                add('empty-value', token)
                continue
            if identity == 1:
                items = value.split(',')
                if len(items) > 16 or not all(ALPN.fullmatch(item) for item in items):
                    add('bad-alpn')
            elif identity == 2:
                if value:
                    add('bad-no-default-alpn')
                if 1 not in seen:
                    add('missing-alpn')
            elif identity == 3 and not number(value):
                add('bad-port')
            elif identity in (4, 6):
                items = value.split(',')
                valid = ipv4 if identity == 4 else ipv6
                if len(items) > 16 or not all(valid(item) for item in items):
                    add('bad-ipv4' if identity == 4 else 'bad-ipv6')
            elif identity == 0:
                items = value.split(',')
                identities = [key_identity(item) for item in items]
                if (len(items) > 16 or None in identities or 0 in identities or
                        len(set(identities)) != len(identities) or any(i not in seen for i in identities)):
                    add('bad-mandatory')
            elif identity == 5:
                add('reserved-ech')
            elif isinstance(identity, int) and 65280 <= identity <= 65534:
                add('private-key', str(identity))
            elif identity not in range(7) and identity != 65535:
                add('unknown-key', token)
    return (priority, target, line_no), findings


def evaluate_bytes(data: bytes, max_bytes: int = 65536, max_lines: int = 64) -> tuple[int, str, str]:
    def failure(message: str) -> tuple[int, str, str]:
        return 2, '', 'svcb-rr-check: {}\n'.format(message)
    if len(data) > max_bytes:
        return failure('too-large')
    try:
        decoded = data.decode('utf-8')
    except UnicodeDecodeError:
        return failure('bad-encoding')
    if '\0' in decoded:
        return failure('bad-encoding')
    lines = re.split(r'\r\n|\r|\n', decoded)
    data_lines = [(n, line) for n, line in enumerate(lines, 1)
                  if line.strip(' \t') and not line.lstrip(' \t').startswith('#')]
    if len(data_lines) > max_lines:
        return failure('too-many-lines')
    records = []
    for n, line in data_lines:
        parsed, findings = record(line, n)
        records.append((parsed, findings))
    aliases = sum(1 for parsed, _ in records if parsed and parsed[0] == 0)
    output = []
    endpoints = []
    failed = False
    for parsed, findings in records:
        if parsed and parsed[0] != 0 and aliases:
            findings.append(('ignored-service-mode', 'line {} info ignored-service-mode\n'.format(parsed[2])))
        findings.sort(key=lambda item: ORDER.index(item[0]))
        output.extend(text for _, text in findings)
        has_error = any(' error ' in text for _, text in findings)
        failed |= has_error
        if parsed and not has_error and (not aliases or parsed[0] == 0):
            endpoints.append(parsed)
    if aliases >= 2:
        output.append('file info multiple-alias\n')
    endpoints.sort(key=lambda item: (item[0], item[2]))
    output.append('endpoints {}\n'.format(len(endpoints)))
    output.extend('endpoint {} {}\n'.format(p, t) for p, t, _ in endpoints)
    output.append('verdict {}\n'.format('fail' if failed else 'pass'))
    return (1 if failed else 0), ''.join(output), ''


def main(argv: 'list[str] | None' = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    usage = 'usage: svcb-rr-check [--max-bytes N] [--max-lines N] <file>\n'
    if argv in (['--help'], ['-h']):
        sys.stdout.write(usage)
        return 0
    def error(message: str) -> int:
        sys.stderr.write('svcb-rr-check: {}\n'.format(message))
        return 2
    if any(not arg or any(c in arg for c in '\n\r\0') for arg in argv):
        return error('usage error')
    limits = {'--max-bytes': 65536, '--max-lines': 64}
    seen = set()
    path = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in limits:
            if arg in seen or i + 1 >= len(argv) or not NUMBER.fullmatch(argv[i + 1]):
                return error('usage error')
            value = int(argv[i + 1])
            if not 1 <= value <= limits[arg]:
                return error('usage error')
            limits[arg] = value
            seen.add(arg)
            i += 2
        elif (arg.startswith('-') and arg != '-') or path is not None:
            return error('usage error')
        else:
            path = arg
            i += 1
    if path is None:
        return error('usage error')
    try:
        if path == '-':
            data = sys.stdin.buffer.read(limits['--max-bytes'] + 1)
        else:
            with open(path, 'rb') as file:
                data = file.read(limits['--max-bytes'] + 1)
    except (OSError, ValueError):
        return error('unreadable')
    code, out, err = evaluate_bytes(data, limits['--max-bytes'], limits['--max-lines'])
    sys.stdout.write(out)
    sys.stderr.write(err)
    return code


if __name__ == '__main__':
    raise SystemExit(main())
