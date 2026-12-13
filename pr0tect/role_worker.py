"""Restricted local inference over synthetic, numeric features. Never loads plugins or weights."""
import ctypes
import errno
import json
import resource
import socket
import sys


def isolate():
    resource.setrlimit(resource.RLIMIT_CPU, (1, 1))
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    lib = ctypes.CDLL('libseccomp.so.2')
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x00050000 | errno.EPERM)
    if not ctx:
        raise RuntimeError('Cannot create isolation filter.')
    allowed = b'read write close fstat newfstatat lseek mmap mremap munmap brk futex clock_gettime getpid gettid rt_sigreturn rt_sigaction rt_sigprocmask exit exit_group'
    for name in allowed.split():
        number = lib.seccomp_syscall_resolve_name(name)
        if number >= 0 and lib.seccomp_rule_add(ctx, 0x7fff0000, number, 0):
            raise RuntimeError('Cannot install isolation rule.')
    if lib.seccomp_load(ctx):
        raise RuntimeError('Cannot load isolation filter.')
    try:
        socket.socket()
    except PermissionError:
        return
    raise RuntimeError('Socket creation permitted.')


def infer(features):
    # Two independent, fixed reference classifiers for the fictional method lab.
    # A nearest-prototype draft selects either the restricted or the read/write contract.
    affected, conflict, evidence, false_positive, missed, missing, added, earlier = features
    prototypes = [((1, 0, 1), 'restrict'), ((0, 0, 1), 'retain'), ((1, 1, 1), 'retain'),
                  ((1, 0, 0), 'retain'), ((0, 0, 0), 'retain')]
    proposal = min((sum(a != b for a, b in zip(features, center)), label)
                   for center, label in prototypes)[1]
    # Linear safety model and separate workflow review have no author output as input.
    risk = 3 * conflict + 2 * added + missed + missing + (1 - evidence) + (1 - affected)
    return [
        ['research', 'evidence-tree-v1', 'evidence' if evidence and not conflict else 'unresolved'],
        ['draft', 'method-nearest-v1', proposal],
        ['review', 'method-linear-v1', 'object' if risk else 'support'],
        ['compatibility', 'fixture-tree-v1', 'object' if false_positive or missing else 'support'],
        ['incident', 'history-tree-v1', 'investigate' if earlier else 'insufficient'],
    ]


if __name__ == '__main__':
    isolate()
    features = json.loads(sys.stdin.buffer.read(256))
    if len(features) != 8 or any(type(x) is not int or x not in (0, 1) for x in features):
        raise ValueError('Expected eight binary inputs.')
    print(json.dumps(infer(features)))
