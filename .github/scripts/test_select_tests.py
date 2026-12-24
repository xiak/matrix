"""Regression coverage for the boundaries between affected and full CI."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import select_tests as ci
from report_tests import report


class SelectionTests(unittest.TestCase):
    def setUp(self):
        self.packages = {
            'api/iam/v1', 'app/identity', 'app/portal', 'app/other', 'app/unrelated',
            'app/ui/platform/cmd/matrix-ui', 'app/service/nodeagent', 'app/service/installation',
            'test/authorityprocess', 'app/service/nodeagent/internal/service/nethttp',
        }

        def is_file(path):
            return path.name == 'BUILD.bazel' and path.parent.as_posix() in self.packages

        files = patch.object(Path, 'is_file', is_file)
        files.start()
        self.addCleanup(files.stop)
        query = patch.object(ci.subprocess, 'check_output')
        self.query = query.start()
        self.addCleanup(query.stop)

    def test_go_selects_transitive_production_and_direct_test_importers(self):
        self.query.return_value = 'app/identity\napp/portal\napp/other\n'
        plan = ci.select({'app/identity/migrations/v1/up.sql'})
        self.assertEqual(set(plan['packages'].split()), {
            './app/identity', './app/portal', './app/other', './test/architecture'})
        self.assertEqual(plan['console'], 'none')
        self.assertFalse(plan['node'] or plan['ha'])
        self.assertIn('//app/identity:all', self.query.call_args.args[0][-1])
        self.assertEqual(set(plan['targets'].split()), {
            '//app/identity:all', '//app/portal:all', '//app/other:all', '//test/architecture:all'})

    @patch.dict(os.environ, MATRIX_LOCAL_GO_GRAPH='1')
    def test_local_rule_edges_keep_tests_terminal_and_follow_transitive_dependencies(self):
        rules = [
            ('identity:id', 'go_library', []),
            ('identity:unit', 'go_test', ['identity:id']),
            ('portal:lib', 'go_library', []),
            ('portal:test', 'go_test', ['identity:id', 'portal:lib']),
            ('unrelated:bin', 'go_binary', ['portal:lib']),
            ('other:files', 'filegroup', ['identity:id']),
            ('other:lib', 'go_library', ['other:files']),
            ('client:cmd', 'go_binary', ['other:lib']),
        ]
        self.query.return_value = '\n'.join(json.dumps({'rule': {
            'name': '//app/' + label, 'ruleClass': kind, 'ruleInput': ['//app/' + dep for dep in deps],
        }}) for label, kind, deps in rules)
        self.assertEqual(ci.reverse_dependencies({'app/identity'}),
                         {'app/identity', 'app/portal', 'app/other', 'app/client'})
        self.assertIn('app/unrelated', ci.reverse_dependencies({'app/identity', 'app/portal'}))

    @patch.dict(os.environ, MATRIX_LOCAL_GO_GRAPH='1')
    def test_unsupported_or_missing_local_rules_use_the_native_graph(self):
        for graph in ['', '{"rule":{"name":"//app/identity:gen","ruleClass":"genrule"}}']:
            with self.subTest(graph=graph):
                self.query.side_effect = [graph, 'app/identity\napp/portal\n']
                self.assertEqual(ci.reverse_dependencies({'app/identity'}), {'app/identity', 'app/portal'})

    def test_early_routing_matches_detailed_selection_without_bazel(self):
        for files in (None, {'docs/a.md'}, {'.github/scripts/report_tests.py'},
                      {'app/identity/source.go'}, {'api/iam/v1/check_test.go'},
                      {ci.UI + 'package-lock.json', ci.ASSETS + 'app.js'}):
            with self.subTest(files=files):
                self.query.reset_mock()
                early, _ = ci.scope(files)
                self.query.assert_not_called()
                self.query.return_value = 'app/identity\napp/ui/platform/cmd/matrix-ui\n'
                detailed = ci.select(files)
                self.assertEqual(early['go'], bool(detailed['packages']))
                self.assertEqual(early['console'], detailed['console'])
                self.assertEqual(early['ci'], detailed['ci'])

    def test_unresolved_root_never_reduces_selection_to_architecture(self):
        self.query.return_value = 'app/portal'
        self.assertEqual(ci.select({'app/identity/main.go'})['packages'], './...')
        self.query.side_effect = subprocess.CalledProcessError(1, 'bazel')
        with self.assertRaises(subprocess.CalledProcessError):
            ci.select({'app/identity/main.go'})

    def test_test_edits_do_not_propagate_to_production_consumers(self):
        plan = ci.select({'api/iam/v1/contract_test.go'})
        self.assertEqual(set(plan['packages'].split()), {'./api/iam/v1', './test/architecture'})
        self.assertEqual(plan['console'], 'none')
        self.assertFalse(plan['api'] or plan['ha'] or plan['node'])

    def test_runtime_fixtures_are_selected_even_for_test_only_changes(self):
        plan = ci.select({'test/authorityprocess/process_test.go'})
        self.assertTrue(plan['ha'])
        self.assertFalse(plan['node'])
        plan = ci.select({'app/service/nodeagent/internal/service/nethttp/runtime_test.go'})
        self.assertTrue(plan['node'])
        self.assertFalse(plan['ha'])

    def test_mixed_change_unions_go_runtime_and_browser_contracts(self):
        self.query.return_value = 'api/iam/v1\napp/service/nodeagent\napp/service/installation\napp/other'
        plan = ci.select({'api/iam/v1/openapi.json', 'app/service/nodeagent/a.go',
                          'app/service/installation/b.go', 'docs/guide.md'})
        self.assertIn('./app/other', plan['packages'].split())
        self.assertTrue(plan['node'] and plan['ha'] and plan['api'])
        self.assertEqual(plan['console'], 'full')

    def test_archive_budget_follows_the_authority_and_both_vaults(self):
        for path in ('app/service/audit/internal/data/postgres/archive.sql',
                     'app/service/audit/internal/usecase/archive/publication.go',
                     'deploy/events/authority-wal.yaml', 'deploy/cmd/matrix-authority/volume_linux.go',
                     'deploy/events/seaweed.yaml', 'deploy/events/testdata/archive-performance.yaml',
                     'test/authorityprocess/archive_performance_test.go',
                     '.github/scripts/archive_performance.py', '.github/workflows/tests.yml'):
            self.assertTrue(ci.scope({path})[0]['archive_performance'], path)
        self.assertTrue(ci.scope(None)[0]['archive_performance'])
        for path in ('docs/features/events/FEAT-016-delivery.md', 'app/service/iam/login.go',
                     ci.UI + 'src/styles/tokens.css', 'test/authorityprocess/directory_performance.mjs'):
            self.assertFalse(ci.scope({path})[0]['archive_performance'], path)

    def test_directory_budget_tracks_shared_controls_and_iam_without_build_id_fanout(self):
        export = ci.ASSETS + 'index.html'
        for change in (None, {export}, {ci.UI + 'src/ui/xiak/table/Table.tsx'},
                       {'app/service/paas/internal/apphosting/data/postgres/application_resources.go'},
                       {'api/iam/v1/authorization_profile.go'},
                       {'app/service/iam/internal/usecase/identityaccess/authorization.go'},
                       {'app/service/iam/internal/data/postgres/migrations/000001_authority/up.sql'},
                       {ci.UI + 'src/features/auth/renderers/AccountUserDirectory.tsx', export},
                       {ci.UI + 'src/features/control-plane/renderers/ExperienceContentRenderer.tsx', export},
                       {ci.UI + 'src/features/auth/renderers/LiveRoleManagement.tsx'},
                       {ci.UI + 'src/ui/xiak/transfer/Transfer.tsx'}, {ci.UI + 'src/ui/xiak/select/Select.tsx'},
                       {ci.UI + 'src/styles/tokens.css'}, {'test/authorityprocess/directory_performance.mjs'},
                       {'test/authorityprocess/process_e2e_test.go'}, {'.github/workflows/tests.yml'}):
            self.assertTrue(ci.scope(change)[0]['directory_performance'], change)
        for change in ({'docs/guide.md'}, {'app/service/other/read.go'},
                       {'app/service/iam/internal/usecase/identityaccess/service_test.go'},
                       {'app/service/paas/internal/apphosting/usecase/nodeenrollment/service.go'},
                       {ci.UI + 'src/features/devops/Build.tsx', export},
                       {ci.UI + 'src/features/auth/Directory.test.tsx', export}):
            self.assertFalse(ci.scope(change)[0]['directory_performance'], change)

    def test_source_and_its_embedded_export_keep_related_selection(self):
        self.query.return_value = 'app/ui/platform/cmd/matrix-ui'
        with patch.object(Path, 'is_file', lambda path: (
                path.name == 'page.tsx' or path.as_posix() == 'app/ui/platform/cmd/matrix-ui/BUILD.bazel')):
            plan = ci.select({ci.UI + 'src/page.tsx', ci.ASSETS + 'index.html'})
        self.assertEqual(plan['console'], 'related')
        self.assertTrue(plan['export'])
        self.assertIn('./app/ui/platform/cmd/matrix-ui', plan['packages'].split())

    def test_deleted_frontend_code_or_shared_setup_requires_console_regression(self):
        for path in ('src/deleted.ts', 'package-lock.json', 'src/test/setup.ts'):
            with self.subTest(path=path):
                self.assertEqual(ci.select({ci.UI + path})['console'], 'full')

    def test_console_export_always_requires_types_and_each_selected_shard_once(self):
        self.assertEqual(ci.console_jobs('none'), [])
        for mode, shards in [('export', []), ('related', ['1/1']), ('full', ['1/3', '2/3', '3/3'])]:
            with self.subTest(mode=mode):
                jobs = ci.console_jobs(mode)
                self.assertCountEqual([job['task'] for job in jobs], ['checks', 'export'] + ['vitest'] * len(shards))
                self.assertCountEqual([j['shard'] for j in jobs if j['task'] == 'vitest'], shards)
        with self.assertRaises(KeyError):
            ci.console_jobs('unknown')

    def test_docs_and_ci_scripts_do_not_require_application_tests(self):
        for path, expected in [('docs/guide.md', False), ('.github/scripts/prepare-release.py', True)]:
            with self.subTest(path=path):
                plan = ci.select({path})
                self.assertEqual(plan['packages'], '')
                self.assertEqual(plan['console'], 'none')
                self.assertEqual(plan['ci'], expected)
        self.query.assert_not_called()

    def test_missing_package_falls_back_to_go_without_forcing_browser_tests(self):
        plan = ci.select({'app/identity/deleted/old.go'})
        self.assertEqual(plan['packages'], './...')
        self.assertEqual(plan['console'], 'none')

    def test_uncertain_scope_cannot_become_an_empty_green_run(self):
        for files in (None, {'go.mod'}, {'go.sum'}, {'MODULE.bazel.lock'}, {'.bazelrc'}, {'new-build-input'}):
            with self.subTest(files=files):
                plan = ci.select(files)
                self.assertEqual(plan['packages'], './...')
                self.assertEqual(plan['console'], 'full')
                self.assertTrue(plan['api'] and plan['ha'] and plan['node'] and plan['ci'])


class ResultTests(unittest.TestCase):
    def test_cached_database_skips_are_not_reported_as_live_passes(self):
        label = '//app/db:postgres_test'
        with tempfile.TemporaryDirectory() as root:
            xml = Path(root, 'test.xml')
            xml.write_text('<testsuites><testsuite><testcase name="TestLive">'
                           '<skipped>private diagnostic</skipped></testcase></testsuite></testsuites>')
            events = [
                {'started': {'startTimeMillis': '1000'}},
                {'id': {'testResult': {'label': label}}, 'testResult': {'testActionOutput': [
                    {'name': 'test.xml', 'uri': xml.as_uri()}]}},
                {'id': {'testSummary': {'label': label}},
                 'testSummary': {'totalNumCached': 1, 'overallStatus': 'PASSED'}},
                {'buildMetrics': {'actionSummary': {
                    'actionCacheStatistics': {'hits': 1},
                    'runnerCount': [{'name': 'disk cache hit', 'count': 2},
                                    {'name': 'internal', 'count': 3}, {'name': 'total', 'count': 6}]}}},
                {'finished': {'finishTimeMillis': '2200'}},
            ]
            summary = report(events, {label, '//app/other:test'})
            self.assertIn('all skipped (cached)', summary)
            self.assertIn('TestLive', summary)
            self.assertNotIn('private diagnostic', summary)
            self.assertIn('3/4 (75.0%)', summary)
            self.assertIn('2/3 (66.7%)', summary)
            self.assertIn('1/2 (50.0%)', summary)
            with self.assertRaises(ValueError):
                report(events, set())


class RepositorySelectionTests(unittest.TestCase):
    def test_real_local_edges_match_native_rdeps_across_contexts(self):
        for roots in [{'app/service/audit/internal/service/nethttp', 'app/ui/platform/internal/web'},
                      {'app/service/paas/internal/managedservice/domain'}, {'api/iam/v1'}]:
            with self.subTest(roots=roots):
                expected = ci.reverse_dependencies(roots)
                self.assertIsNotNone(expected)
                with patch.dict(os.environ, MATRIX_LOCAL_GO_GRAPH='1'):
                    self.assertEqual(ci.reverse_dependencies(roots), expected)

    def test_real_bazel_queries_for_catalog_and_console(self):
        catalog = ci.select({'app/service/paas/internal/managedservice/domain/catalog.go'})
        self.assertIn('//test/authorityprocess:all', catalog['targets'].split())
        self.assertIn('//app/service/paas/cmd/matrix-paas:all', catalog['targets'].split())
        self.assertNotIn('//app/service/iam/cmd/matrix-iam:all', catalog['targets'].split())
        self.assertTrue(catalog['ha'])
        self.assertEqual(catalog['console'], 'none')
        for assets in [ci.ASSETS, ci.CONTROL_ASSETS]:
            console = ci.select({assets + 'index.html'})
            self.assertEqual(set(console['targets'].split()), {
                '//' + assets.removesuffix('/assets/') + ':all', '//test/architecture:all'})
            self.assertEqual(console['console'], 'export')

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
