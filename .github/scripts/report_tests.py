"""Report the selected Go targets from this invocation, including cached JUnit results."""
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from urllib.request import url2pathname
import xml.etree.ElementTree as ET


def ratio(hits, total):
    return f'{hits}/{total} ({hits / total:.1%})' if total else 'n/a'


def results(result):
    xml = next(o for o in result['testActionOutput'] if o['name'] == 'test.xml')
    uri = urlsplit(xml['uri'])
    if uri.scheme != 'file' or uri.netloc:
        raise ValueError('Expected local test.xml')
    cases = ET.parse(url2pathname(uri.path)).findall('.//testcase')
    # Omit diagnostics, connection strings and arbitrary Markdown from the summary.
    skipped = [re.sub(r'[^a-zA-Z0-9_./-]', '_', t.attrib['name'])
               for t in cases if t.find('skipped') is not None]
    return len(cases), skipped


def report(events, inventory):
    cases, summaries = {}, {}
    for event in events:
        if 'started' in event:
            start = int(event['started']['startTimeMillis'])
        if 'finished' in event:
            stop = int(event['finished']['finishTimeMillis'])
        if 'buildMetrics' in event:
            actions = event['buildMetrics']['actionSummary']
        if 'testResult' in event:
            label = event['id']['testResult']['label']
            cases[label] = results(event['testResult'])
        if 'testSummary' in event:
            summaries[event['id']['testSummary']['label']] = event['testSummary']
    if not summaries or cases.keys() != summaries.keys() or not summaries.keys() <= inventory:
        raise ValueError('Missing or inconsistent Bazel test results')
    counts = {r['name']: int(r.get('count', 0)) for r in actions['runnerCount']}
    local = int(actions['actionCacheStatistics'].get('hits', 0))
    disk = counts.get('disk cache hit', 0)
    processes = counts['total'] - counts.get('internal', 0)
    cached = {label for label, s in summaries.items() if s.get('totalNumCached', 0)}
    skipped = sum(len(names) for _, names in cases.values())
    lines = [
        '### Bazel Go tests',
        f'Selected {ratio(len(summaries), len(inventory))} targets. '
        f'Cached results {ratio(len(cached), len(summaries))}. Elapsed {(stop-start)/1000:.3f}s.',
        f'Action hits {ratio(local + disk, local + processes)} excluding internal actions '
        f'({local} local, {disk} disk). Disk reuse {ratio(disk, processes)}.',
        f'JUnit cases skipped including cached results: {skipped}. '
        'A skipped database test requires a separate live acceptance result.',
        '', '| Target | Result | JUnit cases | Skipped |', '|---|---|---:|---:|',
    ]
    for label, (count, names) in sorted(cases.items()):
        status = 'cached' if label in cached else summaries[label]['overallStatus']
        if count and len(names) == count:
            status = 'all skipped' + (' (cached)' if label in cached else '')
        if not count:
            status = 'no cases reported'
        lines.append(f'| `{label}` | {status} | {count} | {len(names)} |')
    for label, (_, names) in sorted(cases.items()):
        if names:
            lines.extend(['', f'Skipped in `{label}`', *[f'- `{name}`' for name in names]])
    return '\n'.join(lines)


if __name__ == '__main__':
    with open(sys.argv[1], encoding='utf-8') as stream:
        summary = report(map(json.loads, stream), set(Path(sys.argv[2]).read_text().splitlines()))
    print(summary)
    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as output:
        print(summary, file=output)
