"""Test command-line parsing, path validation, and main conversion flow."""

import argparse
import datetime
import gzip
import io
import os
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

import acmepcap


class TestArgs(unittest.TestCase):
    """Test command-line argument parsing."""

    def setUp(self) -> None:
        """Create temporary CLI argument paths."""
        self.tmpdir = tempfile.TemporaryDirectory()
        self.input_path = pathlib.Path(self.tmpdir.name) / 'sipmsg.log'
        self.output_path = pathlib.Path(self.tmpdir.name) / 'output.pcap'
        self.input_path.write_bytes(b'')

    def tearDown(self) -> None:
        """Remove temporary CLI argument paths."""
        self.tmpdir.cleanup()

    def test_parse_args_minimal(self) -> None:
        """Parse minimal CLI arguments.

        Verify that all configuration parameters are returned.
        """
        args = [
            'prog', '-f', str(self.input_path), '-o', str(self.output_path)
        ]
        with patch.object(sys, 'argv', args):
            settings = acmepcap.configure()
        self.assertTrue(hasattr(settings, 'file'))
        self.assertTrue(hasattr(settings, 'output'))
        self.assertTrue(hasattr(settings, 'compress'))
        self.assertTrue(hasattr(settings, 'timezone'))
        self.assertTrue(hasattr(settings, 'summary'))
        self.assertFalse(settings.summary)

    def test_parse_args_summary(self) -> None:
        """Enable conversion summary output."""
        args = [
            'prog', '-f', str(self.input_path), '-o', str(self.output_path),
            '--summary'
        ]
        with patch.object(sys, 'argv', args):
            settings = acmepcap.configure()
        self.assertTrue(settings.summary)

    def test_rejects_input_as_output_with_or_without_compression(self) -> None:
        """Stop before opening the input as a plain or compressed output."""
        self.input_path.write_bytes(b'original log')
        args = [
            'prog', '-f', str(self.input_path), '-o', str(self.input_path)
        ]
        for options in ([], ['--compress']):
            with self.subTest(options=options):
                stderr = io.StringIO()
                with patch.object(sys, 'argv', args + options), \
                        patch.object(sys, 'stderr', stderr), \
                        self.assertRaises(SystemExit) as error:
                    acmepcap.main()

                self.assertEqual(error.exception.code, 2)
                self.assertIn('input and output refer to the same file',
                              stderr.getvalue())
                self.assertEqual(self.input_path.read_bytes(), b'original log')

    def test_rejects_output_hard_link_to_input(self) -> None:
        """Compare file identity even when both path names differ."""
        self.input_path.write_bytes(b'original log')
        os.link(self.input_path, self.output_path)
        args = [
            'prog', '-f', str(self.input_path), '-o', str(self.output_path)
        ]
        stderr = io.StringIO()
        with patch.object(sys, 'argv', args), \
                patch.object(sys, 'stderr', stderr), \
                self.assertRaises(SystemExit) as error:
            acmepcap.main()

        self.assertEqual(error.exception.code, 2)
        self.assertIn('input and output refer to the same file',
                      stderr.getvalue())
        self.assertEqual(self.input_path.read_bytes(), b'original log')

    def test_reports_file_comparison_error(self) -> None:
        """Stop without writing if file identity cannot be checked."""
        self.output_path.write_bytes(b'existing capture')
        args = [
            'prog', '-f', str(self.input_path), '-o', str(self.output_path)
        ]
        stderr = io.StringIO()
        with patch.object(sys, 'argv', args), \
                patch.object(sys, 'stderr', stderr), \
                patch.object(pathlib.Path, 'samefile',
                             side_effect=PermissionError), \
                self.assertRaises(SystemExit) as error:
            acmepcap.main()

        self.assertEqual(error.exception.code, 2)
        self.assertIn('cannot compare input and output files',
                      stderr.getvalue())
        self.assertEqual(self.output_path.read_bytes(), b'existing capture')

    def test_can_overwrite_distinct_existing_output(self) -> None:
        """Continue to replace an existing capture that is not the input."""
        self.output_path.write_bytes(b'existing capture')
        args = [
            'prog', '-f', str(self.input_path), '-o', str(self.output_path)
        ]
        with patch.object(sys, 'argv', args):
            acmepcap.main()

        self.assertEqual(self.output_path.stat().st_size, 24)


class TestFileArguments(unittest.TestCase):
    """Test input and output path validators."""

    def setUp(self) -> None:
        """Create a temporary root for path validation."""
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmpdir.name)

    def tearDown(self) -> None:
        """Remove temporary path validation files."""
        self.tmpdir.cleanup()

    def test_input_path_accepts_readable_file(self) -> None:
        """Accept readable input files."""
        path = self.root / 'sipmsg.log'
        path.write_bytes(b'')

        self.assertEqual(acmepcap.input_path(str(path)), path.absolute())

    def test_input_path_rejects_missing_file(self) -> None:
        """Reject missing input files."""
        path = self.root / 'missing.log'

        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.input_path(str(path))

    def test_input_path_rejects_directory(self) -> None:
        """Reject input paths that are directories."""
        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.input_path(str(self.root))

    def test_input_path_rejects_unreadable_file(self) -> None:
        """Reject unreadable input files."""
        path = self.root / 'sipmsg.log'
        path.write_bytes(b'')

        with patch('acmepcap.os.access', return_value=False), \
                self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.input_path(str(path))

    def test_output_path_accepts_new_file(self) -> None:
        """Accept creatable output files."""
        path = self.root / 'output.pcap'

        self.assertEqual(acmepcap.output_path(str(path)), path.absolute())

    def test_output_path_accepts_existing_file(self) -> None:
        """Accept writable existing output files."""
        path = self.root / 'output.pcap'
        path.write_bytes(b'')

        self.assertEqual(acmepcap.output_path(str(path)), path.absolute())

    def test_output_path_rejects_directory(self) -> None:
        """Reject output paths that are directories."""
        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(self.root))

    def test_output_path_rejects_symlink_to_file(self) -> None:
        """Reject output paths that are symlinks to files."""
        target = self.root / 'target.pcap'
        target.write_bytes(b'')
        path = self.root / 'output.pcap'
        path.symlink_to(target)

        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(path))

    def test_output_path_rejects_dangling_symlink(self) -> None:
        """Reject output paths that are dangling symlinks."""
        target = self.root / 'missing.pcap'
        path = self.root / 'output.pcap'
        path.symlink_to(target)

        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(path))

    def test_output_path_rejects_unwritable_file(self) -> None:
        """Reject unwritable existing output files."""
        path = self.root / 'output.pcap'
        path.write_bytes(b'')

        with patch('acmepcap.os.access', return_value=False), \
                self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(path))

    def test_output_path_rejects_missing_parent(self) -> None:
        """Reject output paths with missing parent directories."""
        path = self.root / 'missing' / 'output.pcap'

        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(path))

    def test_output_path_rejects_parent_that_is_not_directory(self) -> None:
        """Reject output paths whose parent is not a directory."""
        parent = self.root / 'not-a-directory'
        parent.write_bytes(b'')
        path = parent / 'output.pcap'

        with self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(path))

    def test_output_path_rejects_unwritable_parent(self) -> None:
        """Reject output paths with unwritable parent directories."""
        path = self.root / 'output.pcap'

        with patch('acmepcap.os.access', return_value=False), \
                self.assertRaises(argparse.ArgumentTypeError):
            acmepcap.output_path(str(path))


class TestMain(unittest.TestCase):
    """Test main conversion flow behavior."""

    def setUp(self) -> None:
        """Create temporary input and output paths."""
        self.tmpdir = tempfile.TemporaryDirectory()
        self.input_path = pathlib.Path(self.tmpdir.name) / 'sipmsg.log'
        self.output_path = pathlib.Path(self.tmpdir.name) / 'output.pcap'

    def tearDown(self) -> None:
        """Remove temporary conversion files."""
        self.tmpdir.cleanup()

    def configure(self, payload: bytes = b'', *, compress: bool = False,
                  summary: bool = False) -> argparse.Namespace:
        """Mock acmepcap.configure with temporary input/output paths."""
        self.input_path.write_bytes(payload)
        return argparse.Namespace(
            file=self.input_path,
            compress=compress,
            output=self.output_path,
            timezone='UTC',
            summary=summary
        )

    def test_with_compression(self) -> None:
        """Write compressed PCAP output."""
        settings = self.configure(compress=True)
        with patch('acmepcap.configure', return_value=settings):
            acmepcap.main()
        self.assertGreater(settings.output.stat().st_size, 0)
        with gzip.open(settings.output, mode='rb') as gzip_file:
            self.assertEqual(len(gzip_file.read()), 24)

    def test_without_compression(self) -> None:
        """Write uncompressed PCAP output."""
        settings = self.configure()
        with patch('acmepcap.configure', return_value=settings):
            acmepcap.main()
        self.assertEqual(settings.output.stat().st_size, 24)

    def test_with_payload(self) -> None:
        """Write a PCAP frame for one SIP payload."""
        settings = self.configure(
            b'Jun 21 12:13:14.567 On [0:0]192.0.2.1:5060 '
            b'sent to 192.0.2.2:5060\n'
            b'spam\n'
            b'----------------------------------------\n'
        )
        with patch('acmepcap.configure', return_value=settings):
            acmepcap.main()
        self.assertEqual(settings.output.stat().st_size, 73)

    def test_summary_is_not_written_by_default(self) -> None:
        """Keep summary output disabled by default."""
        settings = self.configure()
        stderr = io.StringIO()

        with patch('acmepcap.configure', return_value=settings), \
                patch('sys.stderr', stderr):
            acmepcap.main()

        self.assertEqual(stderr.getvalue(), '')

    def test_summary_is_written_when_enabled(self) -> None:
        """Write summary output when requested."""
        settings = self.configure(
            b'Jun 21 12:13:14.567 On [0:0]192.0.2.1:5060 '
            b'sent to 192.0.2.2:5060\n'
            b' spam\n'
            b'----------------------------------------\n',
            summary=True
        )
        stderr = io.StringIO()

        with patch('acmepcap.configure', return_value=settings), \
                patch('sys.stderr', stderr):
            acmepcap.main()

        self.assertEqual(
            stderr.getvalue(),
            'Summary:\n'
            '  converted records: 0\n'
            '  skipped records: 1\n'
            '  skipped non-SIP records: 1\n'
            '  skipped malformed records: 0\n'
            '  skipped timestamp records: 0\n'
            '  skipped empty records: 0\n'
            '  skipped incomplete records: 0\n'
            '  skipped oversized records: 0\n'
        )

    def test_summary_reports_timestamps_outside_pcap_range(self) -> None:
        """Skip out-of-range times and write the valid PCAP boundary values."""
        utc = datetime.timezone.utc
        cases = (
            (
                b'Dec 31 23:59:59.999',
                b'Jan 01 00:00:00.000',
                datetime.datetime(1970, 1, 1, tzinfo=utc),
                (0, 0)
            ),
            (
                b'Feb 07 06:28:15.999',
                b'Feb 07 06:28:16.000',
                datetime.datetime(2106, 2, 7, 6, 28, 16, tzinfo=utc),
                (0xFFFFFFFF, 999_000)
            )
        )
        record_suffix = (
            b' On [0:0]192.0.2.1:5060 sent to 192.0.2.2:5060\n'
            b'spam\n'
            b'----------------------------------------\n'
        )
        for first, last, reference, expected in cases:
            with self.subTest(reference=reference):
                settings = self.configure(
                    first + record_suffix + last + record_suffix,
                    summary=True
                )
                stderr = io.StringIO()

                with patch('acmepcap.configure', return_value=settings), \
                        patch.object(acmepcap.SipMsgLogFile,
                                     '_mtime_reference',
                                     return_value=reference), \
                        patch('sys.stderr', stderr):
                    acmepcap.main()

                capture = self.output_path.read_bytes()
                self.assertEqual(len(capture), 73)
                self.assertEqual(
                    struct.unpack_from(f'{acmepcap.ENDIANNESS}II',
                                       capture, 24),
                    expected
                )
                summary = stderr.getvalue()
                self.assertIn('  converted records: 1\n', summary)
                self.assertIn('  skipped records: 1\n', summary)
                self.assertIn('  skipped timestamp records: 1\n', summary)

    def test_summary_reports_oversized_records(self) -> None:
        """Report oversized records in summary output."""
        payload = 'x' * (acmepcap.MAX_IPV4_UDP_PAYLOAD - 1)
        settings = self.configure(
            'Jun 21 12:13:14.567 On [0:0]192.0.2.1:5060 '
            'sent to 192.0.2.2:5060\n'
            f'{payload}\r\n'
            f'----------------------------------------\n'.encode(),
            summary=True
        )
        stderr = io.StringIO()

        with patch('acmepcap.configure', return_value=settings), \
                patch('sys.stderr', stderr):
            acmepcap.main()

        self.assertEqual(
            stderr.getvalue(),
            'Summary:\n'
            '  converted records: 0\n'
            '  skipped records: 1\n'
            '  skipped non-SIP records: 0\n'
            '  skipped malformed records: 0\n'
            '  skipped timestamp records: 0\n'
            '  skipped empty records: 0\n'
            '  skipped incomplete records: 0\n'
            '  skipped oversized records: 1\n'
        )
