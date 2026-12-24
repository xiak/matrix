"""Select CI from the complete Git diff. Run at the repository root."""
from collections import defaultdict
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


UI = 'app/ui/platform/_frontend/'
ASSETS = 'app/ui/platform/cmd/matrix-ui/assets/'
CONTROL_ASSETS = 'app/ui/platform/cmd/matrix-control-ui/assets/'
ARCHITECTURE = 'test/architecture'


def git(*args):
    return subprocess.check_output(['git', *args]).decode('utf-8', 'surrogateescape')


def changed_files(base):
    # A PR checkout is the synthetic merge. Compare it to its exact first parent,
    # not a moving origin/main. Report both sides of renames, including deletes.
    if not base or not base.strip('0'):
        return None
    try:
        return set(git('diff', '--no-renames', '--name-only', '-z', base, 'HEAD', '--').split('\0')) - {''}
    except subprocess.CalledProcessError:
        return None


PACKAGE = re.compile(r'(?:api|app|deploy|test)(?:/[a-zA-Z0-9_.+-]+)+')


def local_dependents(roots, rules):
    """Follow Bazel's rule inputs without loading third-party workspaces."""
    users = defaultdict(set)
    owners, go, seeds = {}, set(), set()
    for rule in rules:
        label = rule['name']
        kind = rule['ruleClass']
        # An unfamiliar producer could add dependencies through generated
        # files. Let native rdeps resolve it, including any non-local edges.
        if kind not in {'go_test', 'go_library', 'go_binary', 'filegroup', 'sh_binary', '_gazelle_runner'}:
            return None
        if not label.startswith('//') or rule.get('ruleOutput') or label in owners:
            return None
        package = label[2:].split(':')[0]
        owners[label] = package
        if package in roots:
            seeds.add(label)
        if kind in {'go_test', 'go_library', 'go_binary'}:
            go.add(label)
        for dep in rule.get('ruleInput', []):
            if dep.startswith('//'):
                users[dep].add(label)

    # Do not promote a reached test to every other rule in its package.
    seen = set()
    pending = list(seeds)
    while pending:
        current = pending.pop()
        if current not in seen:
            seen.add(current)
            pending.extend(users[current])
    affected = {owners[label] for label in seen & go}
    if not roots <= affected or not all(PACKAGE.fullmatch(p) for p in affected):
        return None
    return affected


def reverse_dependencies(roots):
    if os.environ.get('MATRIX_LOCAL_GO_GRAPH') == '1':
        output = subprocess.check_output([
            'bazel', 'query', '--noimplicit_deps', '--notool_deps', '--order_output=no',
            '--output=streamed_jsonproto', '--proto:output_rule_attrs=', '//...',
        ], text=True)
        affected = local_dependents(roots, (json.loads(line)['rule'] for line in output.splitlines()))
        if affected is not None:
            print(f'Bazel local graph: {len(roots)} changed, {len(affected)} affected Go packages')
            return affected
        print('Unsupported local graph, using native Bazel rdeps')

    # Query rule edges, not a package graph. An import used only by a go_test
    # reaches that test but cannot flow through to clients of its go_library.
    labels = ' '.join('//' + p + ':all' for p in sorted(roots))
    query = f'kind("go_(library|binary|test) rule", rdeps(//..., set({labels})))'
    affected = set(subprocess.check_output([
        'bazel', 'query', '--noimplicit_deps', '--notool_deps', '--output=package', query,
    ], text=True).splitlines())
    if not roots <= affected or not all(PACKAGE.fullmatch(p) for p in affected):
        return None
    return affected


def affected_packages(files):
    production, selected = set(), {ARCHITECTURE}
    for path in files:
        parents = PurePosixPath(path).parents
        owner = next((str(p) for p in parents if Path(p, 'BUILD.bazel').is_file()), '')
        if not PACKAGE.fullmatch(owner) or (path.endswith('.go') and owner != str(parents[0])):
            return None
        if path.endswith('_test.go'):
            selected.add(owner)
        else:
            production.add(owner)
    if production:
        affected = reverse_dependencies(production)
        if affected is None:
            return None
        selected.update(affected)
    return selected


def measures_archive(files):
    if files is None:
        return True
    direct = {'.github/workflows/tests.yml', '.github/scripts/select_tests.py',
              '.github/scripts/archive_performance.py', 'test/authorityprocess/process_e2e_test.go',
              'deploy/events/retention.conf', 'deploy/events/seaweed.yaml'}
    paths = ('api/audit/', 'app/service/audit/cmd/matrix-archive/',
             'app/service/audit/internal/authority/', 'app/service/audit/internal/data/',
             'app/service/audit/internal/domain/archive/', 'app/service/audit/internal/usecase/archive/',
             'app/service/audit/migration/', 'app/service/internal/postgresmigration/',
             'app/service/internal/processmtls/', 'test/authorityprocess/archive',
             'deploy/cmd/matrix-authority/', 'deploy/events/authority', 'deploy/events/archive', 'deploy/events/testdata/archive')
    return bool(direct.intersection(files)) or any(path.startswith(paths) for path in files)


def measures_directory(files):
    if files is None:
        return True
    direct = {'.github/workflows/tests.yml', '.github/scripts/select_tests.py',
              'test/authorityprocess/process_e2e_test.go'}
    if direct.intersection(files) or any(p.startswith('test/authorityprocess/directory_performance') for p in files):
        return True
    # Network and transaction time is part of the live resource budget even
    # when the browser bundle is unchanged. Ignore unrelated workload tests.
    directory_paths = (
        'api/iam/v1/', 'api/paas/v1/', 'app/service/iam/cmd/matrix-iam/',
        'app/service/iam/internal/authority/', 'app/service/iam/internal/usecase/identityaccess/',
        'app/service/iam/internal/data/postgres/', 'app/service/iam/internal/service/nethttp/',
        'app/service/paas/cmd/matrix-paas/', 'app/service/paas/internal/apphosting/port/',
        'app/service/paas/internal/apphosting/service/nethttp/', 'app/service/paas/internal/apphosting/data/iamhttp/',
        'app/service/paas/internal/apphosting/data/postgres/',
        'app/service/paas/internal/apphosting/usecase/applicationlifecycle/',
    )
    if any(path.startswith(directory_paths) and path.endswith(('.go', '.sql')) and not path.endswith('_test.go')
           for path in files):
        return True
    # The exported files carry a build ID that also changes for unrelated
    # features and tests. Use the source diff when it accompanies that export.
    sources = [path[len(UI):] for path in files if path.startswith(UI)]
    if not sources:
        return any(p.startswith(ASSETS) for p in files)
    for source in sources:
        if source.endswith(('.test.ts', '.test.tsx', '.test.mjs')):
            continue
        if source.startswith('src/features/') and not source.startswith((
                'src/features/auth/', 'src/features/control-plane/')):
            continue
        return True
    return False


def scope(files):
    full = files is None
    go, ui = set(), set()
    ci = False
    for path in files or ():
        if path.startswith(('docs/', 'notes/', '.github/assets/')) or path.endswith('/README.md') or path in {
                'README.md', 'AGENTS.md', '.gitignore', '.editorconfig', '.github/dependabot.yml'}:
            continue
        if path.startswith(('.github/workflows/', '.github/scripts/', '.github/actions/')):
            ci = True
        elif path.startswith(UI):
            ui.add(path)
        elif path.startswith(('api/', 'app/', 'deploy/', 'test/')):
            go.add(path)
        else:
            full = True  # dependency graph, checkout settings or unknown input

    production = {path for path in go if not path.endswith('_test.go')}
    # API consumers also read schemas directly, outside the TS import graph.
    api = full or any(path.startswith('api/') for path in production)
    export = full or bool(ui) or any(path.startswith((ASSETS, CONTROL_ASSETS)) for path in go)
    console = 'none'
    if api:
        console = 'full'
    elif ui:
        console = 'related' if all(
            path.startswith(UI + 'src/') and not path.startswith(UI + 'src/test/')
            and Path(path).is_file() for path in ui) else 'full'
    elif export:
        console = 'export'

    # Let the console start without waiting for a Go toolchain or Bazel server.
    # Recompute from the identical checkout and base on the Go runner. Never
    # transport untrusted filenames through workflow outputs.
    return {
        'go': full or bool(go),
        'api': api,
        'console': console,
        'archive_performance': full or measures_archive(files),
        'directory_performance': full or measures_directory(files),
        'export': export,
        'ci': full or ci,
    }, None if full else go


def console_jobs(mode):
    if mode == 'none':
        return []
    # Export checks rely on a mandatory full-project type check even when
    # the diff only touches embedded files. Keep jsdom serial per runner.
    jobs = [{'task': task, 'shard': '1/1'} for task in ('checks', 'export')]
    count = {'export': 0, 'related': 1, 'full': 3}[mode]
    return jobs + [{'task': 'vitest', 'shard': f'{i}/{count}'} for i in range(1, count + 1)]


def select(files):
    plan, go = scope(files)
    packages = None if go is None else affected_packages(go) if go else set()
    production = any(not p.endswith('_test.go') for p in go or ())

    def affects(process, fixture):
        # Test-only edits need a real process only in the fixture that runs it.
        return packages is None or any(p.startswith(fixture) or
            (production and p.startswith(process)) for p in packages)

    return {
        **plan,
        'packages': './...' if packages is None else ' '.join('./' + p for p in sorted(packages)),
        'targets': '//api/... //app/... //deploy/... //test/...' if packages is None else
                   ' '.join('//' + p + ':all' for p in sorted(packages)),
        'node': affects(('app/service/nodeagent', 'app/adapter/infrastructure', 'api/adapter/infrastructure'),
                        'app/service/nodeagent/internal/service/nethttp'),
        'ha': affects(('app/service/installation', 'app/service/iam', 'app/service/internal/postgresmigration'),
                      ('app/service/installation/test/postgresqlha', 'test/authorityprocess')),
    }


def main():
    base = sys.argv[1]
    files = changed_files(base)
    if sys.argv[2:] == ['--scope']:
        plan = scope(files)[0]
        plan['console_jobs'] = json.dumps(console_jobs(plan['console']), separators=(',', ':'))
    else:
        plan = select(files)
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as output:
        for key, value in plan.items():
            print(key, str(value).lower() if isinstance(value, bool) else value, sep='=', file=output)
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
        print('### Test selection', file=summary)
        if files is None:
            print('Full regression requested or diff base unavailable.', file=summary)
        else:
            print(f'{len(files)} changed paths relative to `{base}`.', file=summary)
        if 'targets' in plan:
            print('Bazel selects reverse dependencies of Go rules, plus architecture checks.', file=summary)
        else:
            print('Console selection uses Vitest dependencies for source edits.', file=summary)
        print('\n```', file=summary)
        for key, value in plan.items():
            print(key, 'none' if value == '' else value, file=summary)
        print('```', file=summary)


if __name__ == '__main__':
    main()
