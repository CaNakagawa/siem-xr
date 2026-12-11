"""Test only: run the real host CLI in a pty, rasterize its terminal QR, decode with ZBar.
The decoded link is returned only to the parent browser harness via a private pipe.
"""
import ctypes as c
import ctypes.util
import errno
import os
import pty
import re
import subprocess
import sys

def read_terminal():
    master, slave = pty.openpty()
    try:
        with subprocess.Popen(['npm', 'run', '--silent', 'pair:qr', '--', *sys.argv[1:]],
                              stdout=slave, stderr=slave, stdin=subprocess.DEVNULL) as child:
            os.close(slave)
            data = bytearray()
            while True:
                try:
                    chunk = os.read(master, 8192)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                data.extend(chunk)
            if child.wait():
                raise RuntimeError('QR host command failed')
    finally:
        os.close(master)
    return data.decode().splitlines()

def raster(lines):
    rows = []
    for line in lines:
        pixels = re.sub(r'\x1b\[[0-9;]+m', '', line)
        if pixels and set(pixels) <= set('█▄▀ '):
            for white in ['█▀', '█▄']:
                row = b''.join(bytes([255 if p in white else 0])*6 for p in pixels)
                rows.extend([row]*6)
    if not rows or any(len(r)!=len(rows[0]) for r in rows):
        raise RuntimeError('Unable to rasterize terminal QR')
    return len(rows[0]), len(rows), b''.join(rows)

def decode(width,height,pixels):
    lib = c.CDLL(os.environ.get('SIEMXR_TEST_ZBAR') or ctypes.util.find_library('zbar') or 'libzbar.so.0')
    ptr = c.c_void_p
    def api(name, result, *args):
        fn = getattr(lib,'zbar_'+name)
        fn.restype,fn.argtypes = result,args
        return fn
    scanner = api('image_scanner_create',ptr)()
    image = api('image_create',ptr)()
    try:
        api('image_set_format',None,ptr,c.c_ulong)(image,int.from_bytes(b'Y800','little'))
        api('image_set_size',None,ptr,c.c_uint,c.c_uint)(image,width,height)
        api('image_set_data',None,ptr,ptr,c.c_ulong,ptr)(image,pixels,len(pixels),None)
        if api('scan_image',c.c_int,ptr,ptr)(scanner,image)!=1:
            raise RuntimeError('Expected exactly one decoded QR')
        symbol = api('image_first_symbol',ptr,ptr)(image)
        return api('symbol_get_data',c.c_char_p,ptr)(symbol).decode()
    finally:
        api('image_destroy',None,ptr)(image)
        api('image_scanner_destroy',None,ptr)(scanner)

if __name__=='__main__':
    if sys.stdout.isatty():
        raise SystemExit('Run through the preview harness.')
    print(decode(*raster(read_terminal())))
