"""Regression coverage for the boundaries between affected and full CI."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import select_tests as ci


class SelectionTests(unittest.TestCase):
    def setUp(self):
        graph = {
            'api/iam/v1': (set(), set()),
            'app/identity': ({'api/iam/v1'}, set()),
            'app/portal': ({'app/identity'}, set()),
            'app/other': (set(), {'app/portal'}),
            'app/unrelated': ({'app/other'}, set()),
            'app/ui/paas/internal/web': (set(), set()),
            'app/service/nodeagent': (set(), set()),
            'app/service/installation': (set(), set()),
        }
        mock = patch.object(ci, 'go_graph', return_value=graph)
        self.graph = mock.start()
        self.addCleanup(mock.stop)

    def test_go_selects_transitive_production_and_direct_test_importers(self):
        plan = ci.select({'app/identity/migrations/v1/up.sql'})
        self.assertEqual(set(plan['packages'].split()), {
            './app/identity', './app/portal', './app/other', './test/architecture'})
        self.assertEqual(plan['console'], 'none')
        self.assertFalse(plan['node'] or plan['ha'])

    def test_test_edits_do_not_propagate_to_production_consumers(self):
        plan = ci.select({'api/iam/v1/contract_test.go'})
        self.assertEqual(set(plan['packages'].split()), {'./api/iam/v1', './test/architecture'})
        self.assertEqual(plan['console'], 'none')
        self.assertFalse(plan['api'] or plan['ha'] or plan['node'])

    def test_runtime_fixtures_are_selected_even_for_test_only_changes(self):
        self.graph.return_value['test/authorityprocess'] = (set(), set())
        self.graph.return_value['app/service/nodeagent/internal/service/nethttp'] = (set(), set())
        plan = ci.select({'test/authorityprocess/process_test.go'})
        self.assertTrue(plan['ha'])
        self.assertFalse(plan['node'])
        plan = ci.select({'app/service/nodeagent/internal/service/nethttp/runtime_test.go'})
        self.assertTrue(plan['node'])
        self.assertFalse(plan['ha'])

    def test_mixed_change_unions_go_runtime_and_browser_contracts(self):
        plan = ci.select({'api/iam/v1/openapi.json', 'app/service/nodeagent/a.go',
                          'app/service/installation/b.go', 'docs/guide.md'})
        self.assertIn('./app/other', plan['packages'].split())
        self.assertTrue(plan['node'] and plan['ha'] and plan['api'])
        self.assertEqual(plan['console'], 'full')

    def test_source_and_its_embedded_export_keep_related_selection(self):
        with patch.object(Path, 'is_file', return_value=True):
            plan = ci.select({ci.UI + 'src/page.tsx', ci.ASSETS + 'index.html'})
        self.assertEqual(plan['console'], 'related')
        self.assertTrue(plan['export'])
        self.assertIn('./app/ui/paas/internal/web', plan['packages'].split())

    def test_deleted_frontend_code_or_shared_setup_requires_console_regression(self):
        for path in ('src/deleted.ts', 'package-lock.json', 'src/test/setup.ts'):
            with self.subTest(path=path):
                self.assertEqual(ci.select({ci.UI + path})['console'], 'full')

    def test_docs_and_ci_scripts_do_not_require_application_tests(self):
        for path, expected in [('docs/guide.md', False), ('.github/scripts/prepare-release.py', True)]:
            with self.subTest(path=path):
                plan = ci.select({path})
                self.assertEqual(plan['packages'], '')
                self.assertEqual(plan['console'], 'none')
                self.assertEqual(plan['ci'], expected)
        self.graph.assert_not_called()

    def test_missing_package_falls_back_to_go_without_forcing_browser_tests(self):
        plan = ci.select({'app/identity/deleted/old.go'})
        self.assertEqual(plan['packages'], './...')
        self.assertEqual(plan['console'], 'none')

    def test_uncertain_scope_cannot_become_an_empty_green_run(self):
        for files in (None, {'go.mod'}, {'go.sum'}, {'new-build-input'}):
            with self.subTest(files=files):
                plan = ci.select(files)
                self.assertEqual(plan['packages'], './...')
                self.assertEqual(plan['console'], 'full')
                self.assertTrue(plan['api'] and plan['ha'] and plan['node'] and plan['ci'])

    def test_rename_across_boundaries_and_unavailable_base(self):
        with tempfile.TemporaryDirectory() as directory:
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=directory, text=True,
                                               env=os.environ.copy(), stderr=subprocess.PIPE)

            def commit():
                git('-c', 'user.name=Xiak', '-c', 'user.email=Jellal@aliyun.com', 'commit', '-qm', 'fixture')

            git('init', '-q')
            source = Path(directory, 'old name.go')
            source.write_text('package previous\n')
            git('add', '.')
            commit()
            git('mv', source.name, 'new.go')
            commit()
            with patch.object(ci, 'git', git):
                self.assertEqual(ci.changed_files('HEAD^'), {'old name.go', 'new.go'})
                self.assertIsNone(ci.changed_files('0' * 40))
                self.assertIsNone(ci.changed_files('absent'))
