import base64
import hashlib
from xml.etree import ElementTree as ET

ns = {'': 'http://schemas.microsoft.com/appx/2010/blockmap',
      'b4': 'http://schemas.microsoft.com/appx/2021/blockmap'}


def digest(data):
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


class BlockMap:
    def __init__(self, xml):
        tree = ET.fromstring(xml)
        if (tree.tag != '{' + ns[''] + '}BlockMap'
                or tree.get('HashMethod') != 'http://www.w3.org/2001/04/xmlenc#sha256'):
            raise ValueError('expected a SHA-256 block map')
        self.files = tree.findall('File', ns)

    def check(self, name, data):
        entries = [f for f in self.files if f.get('Name') == name]
        if len(entries) != 1:
            raise ValueError('expected one block map entry')
        file = entries[0]
        size = file.get('Size')
        hashes = [b.get('Hash') for b in file.findall('Block', ns)]
        actual = [digest(data[i:i+65536]) for i in range(0, len(data), 65536)]
        whole = [b.get('Hash') for b in file.findall('b4:FileHash', ns)]
        issues = []
        if size != str(len(data)):
            issues.append(f'file {len(data)} bytes, map {size}')
        if hashes != actual:
            matched = sum(a == b for a, b in zip(hashes, actual))
            issues.append(f'SHA-256 blocks: {matched} matched, file {len(actual)}, map {len(hashes)}')
        if whole and whole != [digest(data)]:
            issues.append('FileHash mismatch')
        if issues:
            raise ValueError('; '.join(issues))
