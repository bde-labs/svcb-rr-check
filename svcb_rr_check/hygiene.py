"""Export tree scan.

A public checkout has a real .git directory. NUL bytes there are normal.
A symlink still fails, including a symlink named .git. A NUL byte in a
project file still fails.
"""

import os


def project_tree_problem(root: str) -> 'str | None':
    root = os.path.abspath(root)
    for current, dirs, files in os.walk(root, followlinks=False):
        kept = []
        for name in dirs:
            path = os.path.join(current, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path) or name == '__pycache__':
                return 'forbidden artifact: ' + rel
            if name == '.git':
                continue
            kept.append(name)
        dirs[:] = kept
        for name in files:
            path = os.path.join(current, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path) or name == '__pycache__' or name.endswith('.pyc'):
                return 'forbidden artifact: ' + rel
            if name == '.git':
                continue
            if os.path.isfile(path):
                with open(path, 'rb') as source:
                    data = source.read()
                if b'\0' in data:
                    return 'NUL in: ' + rel
                try:
                    data.decode('utf-8')
                except UnicodeDecodeError:
                    return 'non-UTF-8 file: ' + rel
    return None
