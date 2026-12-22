"""Install media that cannot encrypt a machine's disk say what helps against that cause (seen 22 Dec 2026 in a virtual
machine that had a TPM and too little memory: it was told to switch the TPM on)."""
import os
import subprocess
import tempfile
import unittest

from kiwiserver import iso


class TestAdvice(unittest.TestCase):
    def said(self, tpm, kb):
        with tempfile.TemporaryDirectory() as t:
            for name, text in (("tpm", tpm), ("mem", "MemTotal: %d kB\n" % kb), ("console", "")):
                with open(os.path.join(t, name), "w") as f:
                    f.write(text)
            s = (iso.TPM_CHECK_SCRIPT.replace("@HOST@", "kiwano").replace("/sys/class/tpm/tpm0/tpm_version_major", t + "/tpm")
                 .replace("/proc/meminfo", t + "/mem").replace("/dev/console /dev/tty1 /dev/ttyS0", t + "/console"))
            r = subprocess.run(["bash", "-c", s], capture_output=True, text=True)
            with open(os.path.join(t, "console")) as f:
                return r.returncode, f.read()

    def test_each_cause_has_its_own_advice(self):
        self.assertEqual(self.said("2\n", 4000000), (0, ""))
        rc, said = self.said("", 4000000)
        self.assertEqual(rc, 1)
        self.assertIn("no TPM 2.0 chip", said)
        self.assertIn("Switch the TPM on", said)
        rc, said = self.said("2\n", 3000000)
        self.assertEqual(rc, 1)
        self.assertIn("less than 4 GB of memory", said)
        self.assertIn("Give it 4 GB of memory and start again", said)
        self.assertNotIn("Switch the TPM on", said)


if __name__ == "__main__":
    unittest.main()
