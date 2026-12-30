"""Run with python -I; replay synthetic text batches without starting either server."""
from pathlib import Path
import runpy
import unittest

run_case = runpy.run_path(str(Path(__file__).with_name('windows_stdio_compare.py')))['run_case']


class BatchTest(unittest.TestCase):
    seq = rx = 0

    def setUp(self):
        self.paths = [Path('private-root') / f'item{i:03}.txt' for i in range(3)]
        self.data = {p: f'sensitive-{i}' for i, p in enumerate(self.paths)}
        self.summary = [f'{p}: text/plain (text)' for p in self.paths]
        self.parts = [dict(type='text', text=f'\n--- {p} contents: ---\n[Reading]\n\n{body}')
                      for p, body in self.data.items()]

    def call(self, name, paths):
        return {'content': [dict(type='text', text='\n'.join(self.summary)), *self.parts]}

    def replay(self):
        run_case(self, 'batch_3', 'rust', Path('.'), self.data, [])

    def test_partial_validates_remaining_bodies_and_redacts_errors(self):
        self.replay()
        self.summary[1] = f'{self.paths[1]}: Error - ENOENT: sensitive-1'
        del self.parts[1]
        with self.assertRaises(AssertionError) as caught:
            self.replay()
        self.assertEqual(str(caught.exception), 'batch failures: 1=missing')
        self.parts[-1]['text'] += 'corrupt'
        with self.assertRaisesRegex(AssertionError, 'body mismatch at index 2'):
            self.replay()

    def test_all_failed_and_request_failure(self):
        self.parts.clear()
        self.summary = [f'{p}: Error - control watch wait failed (root=0, stage=scan, code=6)'
                        for p in self.paths]
        with self.assertRaisesRegex(AssertionError, '^batch failures: 0=watch_wait, 1=watch_wait, 2=watch_wait$'):
            self.replay()

        def refused(name, paths):
            raise ValueError('control watch arm failed sensitive-1')

        self.call = refused
        with self.assertRaisesRegex(AssertionError, '^batch request failed: watch_arm$'):
            self.replay()

    def test_multiple_failures_and_invalid_order(self):
        self.parts.reverse()
        with self.assertRaisesRegex(AssertionError, 'index 0'):
            self.replay()
        self.parts = self.parts[1:2]
        self.summary[0] = f'{self.paths[0]}: Error - control tree changed during snapshot'
        self.summary[2] = f'{self.paths[2]}: Error - sensitive-2'
        with self.assertRaisesRegex(AssertionError, '^batch failures: 0=snapshot, 2=other$'):
            self.replay()
        self.summary.reverse()
        with self.assertRaisesRegex(AssertionError, 'summary mismatch at index 0'):
            self.replay()


if __name__ == '__main__':
    unittest.main()
