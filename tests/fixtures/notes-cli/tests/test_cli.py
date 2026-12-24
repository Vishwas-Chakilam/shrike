import contextlib
import io
import sys
import unittest
from unittest import mock

from notes import cli


class CliTest(unittest.TestCase):
    def run_cli(self, *arguments):
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["notes", *arguments]), contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(output):
            return cli.main(), output.getvalue()

    def test_prints_the_note(self):
        self.assertEqual(self.run_cli("1"), (0, "Water the plants\n"))

    def test_unknown_number(self):
        self.assertEqual(self.run_cli("9"), (1, "notes: there is no note 9\n"))

    def test_nothing_asked(self):
        self.assertEqual(self.run_cli()[0], 2)
