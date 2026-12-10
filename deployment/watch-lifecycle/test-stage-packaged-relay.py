import importlib.util
from pathlib import Path
import tempfile
import unittest

file=Path(__file__).with_name("stage-packaged-relay.py")
spec=importlib.util.spec_from_file_location("stage_packaged",file)
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

class LocalLoader(unittest.TestCase):
    def test_exact_projection_preserves_quoted_semicolon_and_full_trigger(self):
        chunks=m.load_migration(b"-- comment\nCREATE TABLE t(x);\n"
              b"CREATE TRIGGER tr AFTER INSERT ON t BEGIN\n"
              b"  UPDATE t SET x='text; value';\n"
              b"  UPDATE t SET x=x;\nEND;\n-- trailing comment\n")
        self.assertEqual(len(chunks),2)
        self.assertIn("text; value",chunks[-1])
        self.assertTrue(chunks[-1].endswith("END;"))
        with self.assertRaises(ValueError):
            m.load_migration(b"CREATE TABLE t(x); DROP TABLE")

    def test_archive_sha_mismatch_cannot_start(self):
        with tempfile.TemporaryDirectory() as working:
            file=Path(working)/"invalid.tar.gz"
            file.write_bytes(b"not approved packaged input")
            with self.assertRaises(ValueError):
                m.staged_files(file,"0"*64)

if __name__=="__main__":
    unittest.main()
