import os
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from tools.inventory import CATALOG, inventory, probe

class Inventory(unittest.TestCase):
    def test_dictionary(self):
        items=json.loads(CATALOG.read_text())
        self.assertEqual(len(items),len(set(i['id'] for i in items)))
        with TemporaryDirectory() as d:
            rows=inventory(d,items)
        for t,r in zip(items,rows):
            self.assertIn(t['stage'],['P0','P1','P2'])
            self.assertEqual(r['status'],'not_observed' if t['markers'] else 'manual')

    def test_symlink_and_dummy_program(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            (root/'files').mkdir()
            (root/'files/tool').write_text('never execute')
            (root/'alias').symlink_to('files',target_is_directory=True)
            (root/'files/link').symlink_to('tool')
            os.mkfifo(root/'pipe')
            fd=os.open(root,os.O_DIRECTORY)
            try:
                self.assertEqual(probe(fd,'/files/tool'),'hint')
                self.assertEqual(probe(fd,'/alias/tool'),'unverified')
                self.assertEqual(probe(fd,'/files/link'),'unverified')
                self.assertEqual(probe(fd,'/pipe'),'unverified')
                self.assertRaises(ValueError,probe,fd,'/files/../tool')
            finally:
                os.close(fd)
