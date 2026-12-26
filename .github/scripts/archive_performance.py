"""Run the archive budget against a disposable synchronous database pair."""
from pathlib import Path
import json
import os
import secrets
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def wal_snapshot(compose, service, port, backend):
    # Each scenario owns a new cluster. These lifetime counters include
    # provisioning and restore, unlike the steady-state fsync budget.
    query = f"""
        SELECT json_build_object(
            'syncs', sum(fsyncs), 'sync_ms', round(sum(fsync_time)::numeric, 3),
            'writes', sum(writes), 'write_ms', round(sum(write_time)::numeric, 3),
            'fsync', current_setting('fsync'),
            'full_page_writes', current_setting('full_page_writes'),
            'synchronous_commit', current_setting('synchronous_commit'),
            'timing', current_setting('track_wal_io_timing'),
            'sync_method', current_setting('wal_sync_method'),
            'commit_delay_us', current_setting('commit_delay'),
            'commit_siblings', current_setting('commit_siblings'))
        FROM pg_stat_io WHERE object='wal' AND backend_type='{backend}'
    """
    data = compose('exec', '-T', '-u', 'postgres', service, 'psql', '-XAt',
                   '-v', 'ON_ERROR_STOP=1', '-p', port, '-c', query)
    snapshot = json.loads(data)
    if any(snapshot[k] != 'on' for k in ('fsync', 'full_page_writes', 'timing')):
        raise RuntimeError(f'invalid archive durability or timing on {service}')
    return f'archive WAL lifetime {service} {backend} {data}'


def run(scenario):
    project = 'matrix-archive-' + secrets.token_hex(8)
    password = secrets.token_hex(24)
    env = dict(os.environ, MATRIX_ARCHIVE_TRIAL_PASSWORD=password)
    cli = ['docker', 'compose', '-p', project, '-f', 'deploy/events/testdata/archive-performance.yaml']

    def compose(*args):
        return subprocess.check_output([*cli, *args], text=True, env=env, cwd=ROOT).strip()

    try:
        compose('up', '-d', '--wait', '--wait-timeout', '120')
        compose('exec', '-T', '-u', 'postgres', 'primary', 'createdb', 'matrix_authority_archive_trial')
        host, port = compose('port', 'primary', '5432').rsplit(':', 1)
        if host != '127.0.0.1' or not 0 < int(port) <= 65535:
            raise RuntimeError('unexpected database endpoint')
        env['MATRIX_ARCHIVE_TRIAL_PORT'] = port
        for package, case in [('app/service/audit/internal/data/postgres', 'TestArchiveTrialChains'),
                              ('test/authorityprocess', scenario)]:
            result = subprocess.run(['go', 'test', '-json', '-count=1', '-timeout', '6m',
                                     '-run', '^' + case + '$', './' + package], cwd=ROOT,
                                    env=env, stdout=subprocess.PIPE, text=True)
            passed = False
            metrics = []
            for line in result.stdout.splitlines():
                event = json.loads(line)
                message = event.get('Output', '')
                print(message, end='')
                if event.get('Test') == case:
                    passed |= event['Action'] == 'pass'
                    if ': archive ' in message:
                        metrics.append(message.split(': ', 1)[1].strip())
            if case == scenario:
                # Take both snapshots after the measured process exits, also
                # when any percentile is over budget. Never retry a sample.
                for site in [('primary', '5432', 'client backend'), ('peer', '55432', 'walreceiver')]:
                    snapshot = wal_snapshot(compose, *site)
                    print(snapshot)
                    metrics.append(snapshot)
            if metrics and os.environ.get('GITHUB_STEP_SUMMARY'):
                with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as summary:
                    print('### Archive performance (remote_apply, two sites)', '```',
                          *metrics, '```', sep='\n', file=summary)
            result.check_returncode()
            if not passed:
                raise RuntimeError('missing or skipped archive test: ' + case)
    finally:
        compose('down', '-v', '-t', '4')


if __name__ == '__main__':
    # Independent clusters. Exercise recovery even on a latency violation.
    # The original failure propagates when recovery succeeds.
    try:
        run('TestArchivePerformance')
    finally:
        run('TestArchivePublicationRecovery')
