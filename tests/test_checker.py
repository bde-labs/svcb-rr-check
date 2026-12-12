import contextlib
import io
import os
import random
import subprocess
import sys
import tempfile
import unittest

from svcb_rr_check.cli import evaluate_bytes, main
from svcb_rr_check.hygiene import project_tree_problem

CLEAN = b'# synthetic\nSVCB 1 cdn.invalid alpn=h2,h3 port=443\n'
GOOD = 'endpoints 1\nendpoint 1 cdn.invalid\nverdict pass\n'


class Checks(unittest.TestCase):
    def runline(self, text):
        return evaluate_bytes(text.encode(), 65536, 64)

    def check_code(self, line, code, exit_code=1):
        result, out, err = self.runline(line)
        self.assertEqual(result, exit_code, (line, out))
        self.assertIn(code, out)
        self.assertEqual(err, '')
        return out

    def only(self, line, finding):
        self.assertEqual(self.runline(line), (1, 'line 1 error ' + finding + '\nendpoints 0\nverdict fail\n', ''))

    def test_clean_sample(self):
        with open('samples/clean.txt', 'rb') as f:
            self.assertEqual(f.read(), CLEAN)
        self.assertEqual(evaluate_bytes(CLEAN, 65536, 64), (0, GOOD, ''))

    def test_bad_sample(self):
        with open('samples/fail.txt', 'rb') as f:
            self.assertEqual(f.read(), b'1 cdn.invalid port="8004"\n')
        self.only('1 cdn.invalid port="8004"', 'bad-port')

    def test_empty_and_comments(self):
        for data in (b'', b'# note\n\n'):
            self.assertEqual(evaluate_bytes(data, 65536, 64), (0, 'endpoints 0\nverdict pass\n', ''))

    def test_physical_line_number(self):
        self.check_code('\n1 cdn.invalid port=no\n', 'line 2 error bad-port')

    def test_type_token(self):
        self.assertEqual(self.runline('HTTPS 1 cdn.invalid alpn=h2'), self.runline('1 cdn.invalid alpn=h2'))
        for line in ('svcb 1 cdn.invalid', 'SVCB'):
            self.only(line, 'bad-priority')

    def test_bad_line_chars(self):
        for char in ('\\', '(', ')', ';', '١', '\f', '\v', '\u2028'):
            self.only('1 cdn.invalid ' + char, 'bad-line')

    def test_bad_line_bounds(self):
        for line in ('a' * 1025, '1 cdn.invalid ' + ' '.join('p%d=a' % n for n in range(33)), '1 cdn.invalid key667=' + 'a' * 256):
            self.only(line, 'bad-line')
        out = self.check_code('1 cdn.invalid ' + ' '.join('p%d=a' % n for n in range(32)), 'endpoint 1 cdn.invalid', 0)
        self.assertEqual([s.split()[-1] for s in out.splitlines() if 'unknown-key' in s], ['p%d' % n for n in range(32)])
        self.only('00 cdn.invalid ' + ' '.join('p%d=a' % n for n in range(33)), 'bad-priority')
        self.only('00 cdn.invalid key667=' + 'a' * 256, 'bad-line')
        self.only('00 cdn.invalid key667=' + 'a' * 256 + ' ' + ' '.join('p%d=a' % n for n in range(32)), 'bad-line')

    def test_bad_priority(self):
        for value in ('00', '+1', '65536'):
            self.only(value + ' cdn.invalid', 'bad-priority')
        self.only('1', 'bad-target')

    def test_bad_target(self):
        for line in ('1', '1 _cdn.invalid', '1 -bad.invalid', '1 bad-.invalid', '1 a..b'):
            self.only(line, 'bad-target')
        self.check_code('1 a--b.invalid', 'endpoint 1 a--b.invalid', 0)
        name = '.'.join(['a' * 63, 'b' * 63, 'c' * 63, 'd' * 61])
        self.assertEqual(self.runline('1 ' + name)[0], 0)
        self.only('1 ' + name + '.', 'bad-target')

    def test_trailing_dot_and_root(self):
        self.check_code('1 cdn.invalid.', 'endpoint 1 cdn.invalid\n', 0)
        self.check_code('1 . port=53', 'endpoint 1 .\n', 0)
        out = self.check_code('HTTPS 0 .', 'alias-unavailable', 0)
        self.assertIn('endpoint 0 .\n', out)

    def test_alias_params(self):
        for param in ('alpn=h2', 'ech=zz'):
            out = self.check_code('0 cdn.invalid ' + param, 'warning alias-params', 0)
            self.assertNotIn('reserved-ech', out)
            self.assertIn('endpoint 0 cdn.invalid', out)

    def test_alias_key_errors_still_suppress(self):
        out = self.check_code('0 cdn.invalid ALPN=h2\n1 edge.invalid alpn=h2', 'error bad-key')
        for code in ('alias-params', 'ignored-service-mode', 'endpoints 0'):
            self.assertIn(code, out)

    def test_duplicate_unknown(self):
        out = self.check_code('1 cdn.invalid key123=abc key123=def', 'duplicate-key key123')
        self.assertLess(out.index('duplicate-key key123'), out.index('unknown-key key123'))

    def test_invalid_key(self):
        self.only('1 cdn.invalid key65535=a', 'invalid-key')
        out = self.check_code('1 cdn.invalid key65535=a key65535=b', 'duplicate-key key65535')
        self.assertEqual(out.count('invalid-key'), 2)
        self.only('1 cdn.invalid key65536=a', 'bad-key')

    def test_odd_key_spellings(self):
        for key in ('key0001', 'key100000'):
            self.check_code('1 cdn.invalid ' + key + '=a', 'unknown-key ' + key, 0)
        for key in ('ALPN=h2', '=zz'):
            self.only('1 cdn.invalid ' + key, 'bad-key')

    def test_name_number_duplicate(self):
        self.check_code('1 cdn.invalid alpn=h2 key1=h3', 'duplicate-key key1')
        self.assertEqual(self.runline('1 cdn.invalid key1=h2'), (0, GOOD, ''))

    def test_empty_values(self):
        for key in ('alpn', 'port', 'ipv4hint', 'ipv6hint', 'mandatory', 'key3='):
            self.only('1 cdn.invalid ' + key, 'empty-value ' + key.rstrip('='))
        self.only('1 cdn.invalid port=1 port=99999', 'duplicate-key port')

    def test_alpn(self):
        for value in ('http/1.1', 'h3-19', ','.join(['ab'] * 16)):
            self.assertEqual(self.runline('1 cdn.invalid alpn=' + value)[0], 0)
        for value in ('h2,', '"h2"', ','.join(['h2'] * 17)):
            self.only('1 cdn.invalid alpn=' + value, 'bad-alpn')

    def test_no_default_alpn(self):
        self.assertEqual(self.runline('1 cdn.invalid no-default-alpn alpn=h2')[0], 0)
        out = self.check_code('1 cdn.invalid no-default-alpn=abc', 'bad-no-default-alpn')
        self.assertIn('missing-alpn', out)
        self.only('1 cdn.invalid no-default-alpn', 'missing-alpn')
        out = self.check_code('1 cdn.invalid no-default-alpn alpn=', 'empty-value alpn')
        self.assertNotIn('missing-alpn', out)

    def test_port(self):
        for value in ('0', '65535'):
            self.assertEqual(self.runline('1 cdn.invalid port=' + value)[0], 0)
        for value in ('"8004"', '053', '65536'):
            self.only('1 cdn.invalid port=' + value, 'bad-port')

    def test_ipv4(self):
        self.assertEqual(self.runline('1 cdn.invalid ipv4hint=0.0.0.0,255.255.255.255')[0], 0)
        for value in ('192.0.2.01', '192.0.2.1,', '192.0.2', ','.join(['192.0.2.1'] * 17)):
            self.only('1 cdn.invalid ipv4hint=' + value, 'bad-ipv4')

    def test_ipv6(self):
        for value in ('::', '2001:db8::1', '2001:db8::192.0.2.33', ':1'):
            self.assertEqual(self.runline('1 cdn.invalid ipv6hint=' + value)[0], 0)
        for value in (':::', 'gg::1', '1:::2', '1.2.3.4::1', '1.2.3.4::5.6.7.8'):
            self.only('1 cdn.invalid ipv6hint=' + value, 'bad-ipv6')

    def test_mandatory(self):
        self.assertEqual(self.runline('1 cdn.invalid mandatory=alpn,port alpn=h2 port=443')[0], 0)
        for params in ('mandatory=key123', 'mandatory=mandatory alpn=h2', 'mandatory=alpn,key1 alpn=h2'):
            self.check_code('1 cdn.invalid ' + params, 'bad-mandatory')
        out = self.check_code('1 cdn.invalid mandatory=key123,key123 key123=abc', 'bad-mandatory')
        self.assertIn('unknown-key key123', out)
        self.check_code('1 cdn.invalid mandatory=ech ech=zz', 'reserved-ech', 0)

    def test_reserved_private_unknown(self):
        cases = (
            ('ech=aabb', 'reserved-ech', 'aabb'),
            ('key5=aabb', 'reserved-ech', 'aabb'),
            ('key65280=a', 'private-key 65280', 'a'),
            ('key65280=', 'private-key 65280', ''),
            ('key667=hello', 'unknown-key key667', 'hello'),
            ('key7', 'unknown-key key7', ''),
        )
        for key, code, value in cases:
            out = self.check_code('1 cdn.invalid ' + key, code, 0)
            if not value:
                continue
            visible = out.split() if len(value) == 1 else out
            self.assertNotIn(value, visible)
        self.only('1 cdn.invalid key7=', 'bad-line')

    def test_ignored_and_multiple_alias(self):
        out = self.check_code('0 cdn.invalid\n1 edge.invalid', 'ignored-service-mode', 0)
        self.assertNotIn('endpoint 1 ', out)
        out = self.check_code('0 cdn.invalid\n0 edge.invalid', 'file info multiple-alias', 0)
        self.assertLess(out.index('endpoint 0 cdn.invalid'), out.index('endpoint 0 edge.invalid'))

    def test_endpoint_order(self):
        out = self.runline('2 edge.invalid\n1 cdn.invalid alpn=h2')[1]
        self.assertLess(out.index('endpoint 1'), out.index('endpoint 2'))

    def test_marker_hidden(self):
        code, out, err = self.runline('1 cdn.invalid ech=aabbccdd')
        self.assertEqual(code, 0)
        self.assertNotIn('aabbccdd', out + err)

    def call_main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_help_joined_words(self):
        for columns in ('40', '80'):
            for flag in ('--help', '-h'):
                proc = subprocess.run(
                    ['sh', '-c', 'COLUMNS=$1; export COLUMNS; exec "$2" -B -m svcb_rr_check "$3"',
                     'help-test', columns, sys.executable, flag],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                )
                self.assertEqual(
                    (proc.returncode, ' '.join(proc.stdout.decode().split()), proc.stderr),
                    (0, 'usage: svcb-rr-check [--max-bytes N] [--max-lines N] <file>', b''),
                )

    def test_usage_error_one_line(self):
        for args in ([], ['a', 'b'], ['--nope'], ['--max-bytes=10'], ['--max-bytes'], ['--max-bytes', '0'], ['--max-bytes', '65537'], ['--max-bytes', '08'], ['--max-lines', '1', '--max-lines', '1'], [''], ['-n'], ['a\nb']):
            self.assertEqual(self.call_main(args), (2, '', 'svcb-rr-check: usage error\n'))

    def test_unreadable(self):
        for path in ('missing-file-does-not-exist', '.'):
            self.assertEqual(self.call_main([path]), (2, '', 'svcb-rr-check: unreadable\n'))

    def test_too_large_and_encoding(self):
        for data, cap, error in ((b'a' * 11, 10, 'too-large'), (b'a' * 65537, 65536, 'too-large'), (b'\0', 65536, 'bad-encoding'), (b'\xff', 65536, 'bad-encoding')):
            self.assertEqual(evaluate_bytes(data, cap, 64), (2, '', 'svcb-rr-check: ' + error + '\n'))

    def test_too_many_lines(self):
        for count, cap in ((3, 2), (65, 64)):
            self.assertEqual(evaluate_bytes(b'1 cdn.invalid\n' * count, 65536, cap), (2, '', 'svcb-rr-check: too-many-lines\n'))
        code, out, err = evaluate_bytes(b'1 cdn.invalid\n' * 64 + b'# note\n', 65536, 64)
        self.assertEqual((code, err), (0, ''))
        self.assertIn('verdict pass\n', out)

    def test_module_and_cli_module(self):
        for module, path in (('svcb_rr_check', 'samples/clean.txt'), ('svcb_rr_check.cli', 'samples/clean.txt'), ('svcb_rr_check', '-')):
            proc = subprocess.run([sys.executable, '-B', '-m', module, path], input=CLEAN, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual((proc.returncode, proc.stdout.decode(), proc.stderr), (0, GOOD, b''))
        proc = subprocess.run([sys.executable, '-B', '-c', 'import svcb_rr_check; import svcb_rr_check.cli'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, b'', b''))

    def test_fuzz_short_random(self):
        rng = random.Random(2919)
        chars = ' ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-.,=:/+_~"\t\\();'
        for _ in range(200):
            line = ''.join(rng.choice(chars) for _ in range(rng.randrange(41)))
            code, out, err = self.runline(line)
            self.assertIn(code, (0, 1))
            self.assertEqual(err, '')
            self.assertTrue(out.endswith('verdict pass\n') or out.endswith('verdict fail\n'))

    def test_project_tree_is_clean(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
        self.assertIsNone(project_tree_problem(root))

    def test_git_directory_nul_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            git_dir = os.path.join(tmp, '.git')
            os.mkdir(git_dir)
            with open(os.path.join(git_dir, 'index'), 'wb') as index:
                index.write(b'\0')
            with open(os.path.join(tmp, 'README.md'), 'w', encoding='utf-8') as readme:
                readme.write('ok\n')
            self.assertIsNone(project_tree_problem(tmp))

    def test_git_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, '.git'), 'w', encoding='utf-8') as gitfile:
                gitfile.write('gitdir: ../other\n')
            with open(os.path.join(tmp, 'README.md'), 'w', encoding='utf-8') as readme:
                readme.write('ok\n')
            self.assertIsNone(project_tree_problem(tmp))

    def test_project_file_nul_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, 'bad.txt'), 'wb') as bad:
                bad.write(b'a\0b')
            self.assertEqual(project_tree_problem(tmp), 'NUL in: bad.txt')

    def test_git_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, 'outside')
            os.mkdir(target)
            os.symlink(target, os.path.join(tmp, '.git'), target_is_directory=True)
            self.assertEqual(project_tree_problem(tmp), 'forbidden artifact: .git')


if __name__ == '__main__':
    unittest.main()
