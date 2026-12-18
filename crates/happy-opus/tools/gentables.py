#!/usr/bin/env python3
"""Generates src/tables.rs from a libopus 1.3.1 source tree (its celt/ folder):

    tools/gentables.py <libopus source> src/tables.rs

The tables are the 48 kHz mode's: band layout, allocation, window, allocation caches, FFT
and MDCT twiddles, and the PVQ codebook sizes, copied digit for digit.
"""
import os
import re
import sys


def without_custom_modes(text):
    """Drops the CUSTOM_MODES branches of #if blocks, keeping their #else."""
    out, stack = [], []  # stack of (is_custom, keeping)
    for line in text.split('\n'):
        d = line.strip()
        if d.startswith('#if'):
            custom = 'CUSTOM_MODES' in d and '!' not in d
            stack.append([custom, not custom])
            continue
        if d.startswith('#else') and stack:
            if stack[-1][0]:
                stack[-1][1] = True
            continue
        if d.startswith('#endif') and stack:
            stack.pop()
            continue
        if all(keep for _, keep in stack):
            out.append(line)
    return '\n'.join(out)


def array(path, name):
    text = without_custom_modes(open(path).read())
    m = re.search(r'%s\s*\[\s*\w*\s*\]\s*=\s*\{(.*?)\};' % re.escape(name), text, re.S)
    body = re.sub(r'/\*.*?\*/', '', m.group(1), flags=re.S)
    return [x.strip() for x in body.replace('{', ' ').replace('}', ' ').split(',') if x.strip()]


def as_float(x):
    x = x.rstrip('f')
    return x if ('e' in x or '.' in x) else x + '.0'


def as_int(x):
    return x.rstrip('uUlL')


def rows(values, per):
    return '\n'.join('    ' + ', '.join(values[i:i + per]) + ',' for i in range(0, len(values), per))


def main(src, dst):
    celt = os.path.join(src, 'celt')
    modes = os.path.join(celt, 'modes.c')
    static = os.path.join(celt, 'static_modes_float.h')
    cwrs = os.path.join(celt, 'cwrs.c')
    out = [
        '//! Tables of the 48 kHz CELT mode, generated from libopus 1.3.1',
        '//! (`static_modes_float.h`, `modes.c`, `cwrs.c`) by `tools/gentables.py`.',
        '',
        "// The values are libopus' own, digit for digit.",
        '#![allow(clippy::approx_constant, clippy::excessive_precision)]',
        '',
    ]

    def emit(name, rname, ty, path, conv, per, doc=None):
        v = [conv(x) for x in array(path, name)]
        out.append('/// %s' % (doc or '`%s`.' % name))
        out.append('pub static %s: [%s; %d] = [' % (rname, ty, len(v)))
        out.append(rows(v, per))
        out.append('];')
        out.append('')

    emit('eband5ms', 'EBANDS', 'i16', modes, as_int, 22,
         'Band edges in units of 2.5 ms MDCT bins (RFC 6716 Table 55).')
    emit('band_allocation', 'BAND_ALLOCATION', 'u8', modes, as_int, 21,
         'Bit allocation table, 1/32 bit per sample (RFC 6716 Table 57).')
    emit('window120', 'WINDOW', 'f32', static, as_float, 6, 'The 120-sample overlap window.')
    emit('logN400', 'LOG_N', 'i16', static, as_int, 21, 'log2 of the band widths in 1/8 bits.')
    emit('cache_index50', 'CACHE_INDEX', 'i16', static, as_int, 21)
    emit('cache_bits50', 'CACHE_BITS', 'u8', static, as_int, 16)
    emit('cache_caps50', 'CACHE_CAPS', 'u8', static, as_int, 21)
    v = [as_float(x) for x in array(static, 'fft_twiddles48000_960')]
    out.append('/// The FFT twiddles for 480 points, `[re, im]`.')
    out.append('pub static FFT_TWIDDLES: [[f32; 2]; %d] = [' % (len(v) // 2))
    for i in range(0, len(v), 6):
        out.append('    ' + ' '.join('[%s, %s],' % (v[j], v[j + 1]) for j in range(i, min(i + 6, len(v)), 2)))
    out.append('];')
    out.append('')
    for n in (480, 240, 120, 60):
        emit('fft_bitrev%d' % n, 'FFT_BITREV%d' % n, 'i16', static, as_int, 16)
    emit('mdct_twiddles960', 'MDCT_TWIDDLES', 'f32', static, as_float, 6)
    emit('CELT_PVQ_U_DATA', 'PVQ_U_DATA', 'u32', cwrs, as_int, 8,
         'The PVQ codebook sizes V(n, k), row by row (cwrs.c).')
    open(dst, 'w').write('\n'.join(out))


if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2])
