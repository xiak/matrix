"""Select CI from the complete Git diff. Run at the repository root."""
from collections import defaultdict
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys


UI = 'app/ui/paas/_frontend/'
ASSETS = 'app/ui/paas/internal/web/assets/'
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


def go_graph():
    # Use each package's actual build and test imports on the runner.
    template = '{{.ImportPath}}|{{join .Imports " "}}|{{join .TestImports " "}} {{join .XTestImports " "}}'
    listing = subprocess.check_output(['go', 'list', '-f', template, './...'], text=True)
    module = subprocess.check_output(['go', 'list', '-m'], text=True).strip() + '/'
    graph = {}
    for line in listing.splitlines():
        name, imports, tests = line.split('|')
        graph[name.removeprefix(module)] = tuple(
            {p.removeprefix(module) for p in group.split() if p.startswith(module)}
            for group in (imports, tests))
    return graph


def affected_packages(files, graph):
    reverse, test_users = defaultdict(set), defaultdict(set)
    for package, (imports, test_imports) in graph.items():
        for dependency in imports:
            reverse[dependency].add(package)
        for dependency in test_imports:
            test_users[dependency].add(package)

    production, selected = set(), {ARCHITECTURE}
    for path in files:
        # Match SQL migrations, embedded UI and contract examples to their
        # nearest package. A vanished package can no longer be resolved safely.
        parents = PurePosixPath(path).parents
        owner = next((str(parent) for parent in parents if str(parent) in graph), None)
        if not owner or (path.endswith('.go') and owner != str(parents[0])):
            return None
        if path.endswith('_test.go'):
            selected.add(owner)
        else:
            production.add(owner)
    pending = list(production)
    while pending:
        package = pending.pop()
        selected.update(test_users[package])
        for dependent in reverse[package] - production:
            production.add(dependent)
            pending.append(dependent)
    return selected | production


def select(files):
    full = files is None
    go, ui = set(), set()
    ci = False
    for path in files or ():
        if path.startswith(('docs/', 'notes/', '.github/assets/')) or path.endswith('/README.md') or path in {
                'README.md', 'AGENTS.md', '.gitignore', '.editorconfig', '.github/dependabot.yml'}:
            continue
        if path.startswith(('.github/workflows/', '.github/scripts/')):
            ci = True
        elif path.startswith(UI):
            ui.add(path)
        elif path.startswith(('api/', 'app/', 'deploy/', 'test/')):
            go.add(path)
        else:
            full = True  # dependency graph, checkout settings or unknown input

    packages = set()
    if full:
        packages = None
    elif go:
        packages = affected_packages(go, go_graph())
    production = {path for path in go if not path.endswith('_test.go')}
    # API consumers also read schemas directly, outside the TS import graph.
    api = full or any(path.startswith('api/') for path in production)
    export = full or bool(ui) or any(path.startswith(ASSETS) for path in go)
    console = 'none'
    if api:
        console = 'full'
    elif ui:
        console = 'related' if all(
            path.startswith(UI + 'src/') and not path.startswith(UI + 'src/test/')
            and Path(path).is_file() for path in ui) else 'full'
    elif export:
        console = 'export'

    def affects(process, fixture):
        # Test-only edits need a real process only in the fixture that runs it.
        return packages is None or any(p.startswith(fixture) or
            (production and p.startswith(process)) for p in packages)

    return {
        'packages': './...' if packages is None else ' '.join('./' + p for p in sorted(packages)),
        'api': api,
        'console': console,
        'export': export,
        'ci': full or ci,
        'node': affects(('app/service/nodeagent', 'app/adapter/infrastructure', 'api/adapter/infrastructure'),
                        'app/service/nodeagent/internal/service/nethttp'),
        'ha': affects(('app/service/installation', 'app/service/iam', 'app/service/internal/postgresmigration'),
                      ('app/service/installation/test/postgresqlha', 'test/authorityprocess')),
    }


def main():
    base = sys.argv[1]
    files = changed_files(base)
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
        print('Go includes production and test importers, plus architecture checks.', file=summary)
        print('Console selection uses Vitest dependencies for source edits.', file=summary)
        print('\n```', file=summary)
        for key, value in plan.items():
            print(key, 'none' if value == '' else value, file=summary)
        print('```', file=summary)


if __name__ == '__main__':
    main()
