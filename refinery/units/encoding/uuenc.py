from __future__ import annotations

import binascii
import itertools
import pathlib
import re

from refinery.lib import chunks
from refinery.lib.meta import MV, metavars
from refinery.lib.structures import MemoryFile
from refinery.units import RefineryPartialResult, Unit


class uuenc(Unit):
    """
    Uuencode encoding and decoding. A legacy Unix-to-Unix encoding used for transferring binary data
    over text channels, predating MIME.
    """
    def process(self, data):
        header = re.search(
            B'^begin ([0-7]{3}) (.*?)\\r?$', data, flags=re.M)
        if header is None:
            raise ValueError('invalid uu header')
        output = bytearray()
        lines = data[header.end():].splitlines()
        eol = False
        k = 0
        for k, line in enumerate(itertools.islice(lines, 1, None)):
            if eol and line[:3] == b'end':
                path = header[2]
                if path != B'-':
                    output = self.labelled(output, **{MV.PATH: path})
                return output
            # A space encodes zero, and trailing spaces may have been stripped.
            count = line[0] - 0x20 if line else 0
            if count not in range(0x41):
                raise ValueError(F'Invalid length encoding 0x{line[0]:02X} in line {k}.')
            count %= 0x40
            eol = count == 0
            if eol:
                continue
            size = 1 + 4 * ((count + 2) // 3)
            if len(line) < size and k + 2 == len(lines):
                output.extend(binascii.a2b_uu(line)[:(len(line) - 1) * 3 // 4])
                break
            try:
                output.extend(binascii.a2b_uu(line[:size]))
            except binascii.Error as error:
                raise ValueError(F'{error} in line {k}.') from error
        raise RefineryPartialResult(F'Data truncated in line {k}', output)

    def reverse(self, data):
        meta = metavars(data)
        path = meta.get(MV.PATH, None)
        name = path and pathlib.Path(path).name or '-'
        view = memoryview(data)
        with MemoryFile() as stream:
            stream.write(B'begin 666 ')
            stream.write(name.encode(self.codec))
            for k in range(0, len(view), 45):
                slice = view[k:k + 45]
                stream.write_byte(0x0A)
                stream.write_byte(0x20 + len(slice))
                for chunk in chunks.unpack(slice, 3, bigendian=True, pad=True):
                    for j in range(3, -1, -1):
                        stream.write_byte(0x20 + (((chunk >> j * 6) & 0x3F) or 0x40))
            stream.write(B'\n`\nend\n')
            return stream.getvalue()

    @classmethod
    def handles(cls, data):
        if len(data) < 16:
            return False
        if data[:6] == B'begin ':
            return re.fullmatch(B'[0-7]{3}', data[6:9]) is not None
