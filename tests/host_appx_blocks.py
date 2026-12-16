from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from appx_blocks import BlockMap

data = b'a' * 65536 + b'abc'
start = ('<BlockMap xmlns="http://schemas.microsoft.com/appx/2010/blockmap" '
         'xmlns:b4="http://schemas.microsoft.com/appx/2021/blockmap" '
         'HashMethod="http://www.w3.org/2001/04/xmlenc#sha256">')
first = '<Block Hash="v3GLb2U768GE4UefGTW42pdNcBuJOvz0nnAfPi+fnFo=" Size="83"/>'
last = '<Block Hash="ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="/>'
whole = '<b4:FileHash Hash="CcvF20RcDCBpP+jyHL6gLMIsQjprRBnNd/XXwR034I4="/>'
entry = f'<File Name="sample" Size="65539">{first}{last}{whole}</File>'
xml = start + entry + '</BlockMap>'


def reject(table, payload, reason):
    try:
        BlockMap(table).check('sample', payload)
    except ValueError as error:
        if reason in str(error):
            return
        raise
    raise AssertionError(f'Expected rejection: {reason}')


BlockMap(xml).check('sample', data)
BlockMap(xml.replace(whole, '')).check('sample', data)
reject(xml.replace('sha256', 'sha1'), data, 'SHA-256 block map')
reject(xml.replace(entry, ''), data, 'one block map entry')
reject(xml.replace(entry, entry * 2), data, 'one block map entry')
reject(xml.replace('65539', '999999999999'), data, 'file 65539 bytes')
reject(xml.replace(last, ''), data, 'file 2, map 1')
reject(xml.replace(whole, whole * 2), data, 'FileHash mismatch')
reject(xml.replace('CcvF20', 'DcvF20'), data, 'FileHash mismatch')
reject(xml, data[:-1] + b'd', '1 matched')
reject(xml, data[:65536], 'file 1, map 2')
print('[PASS] AppX block boundaries, file size, unique entry, SHA-256 and FileHash')
