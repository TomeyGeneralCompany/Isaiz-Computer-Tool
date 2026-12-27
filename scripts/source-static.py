#!/usr/bin/env python3
"""Offline bounded static lead collection inside bubblewrap."""
import argparse
import json
import os
from pathlib import Path
import re
import resource
import selectors
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
STATIC_LIMITATION = (
    'Detectors produce advisory candidates, not verified findings. '
    'Inspect and independently reproduce before reporting.'
)
MAX_SCANNER_OUTPUT_BYTES = 64 * 1024**2


def user_thread_count(proc=Path('/proc'), uid=None):
    """Linux RLIMIT_NPROC counts *all* threads of the real UID, not sandbox children."""
    uid = os.getuid() if uid is None else uid
    total = 0
    try:
        for entry in proc.iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                status = (entry / 'status').read_text()
                fields = dict(line.split(':', 1) for line in status.splitlines() if ':' in line)
                real_uid = int(fields['Uid'].split()[0])
                if real_uid == uid:
                    total += max(1, int(fields['Threads'].strip()))
            except (OSError, ValueError, KeyError):
                continue
    except OSError:
        return None
    return total or None


def scanner_nproc_limit():
    """Allow 64 scanner tasks beyond the current UID load, respecting host limits."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
    existing = user_thread_count()
    desired = max(64, existing + 64 if existing is not None else 512)
    for inherited in (soft, hard):
        if inherited != resource.RLIM_INFINITY:
            desired = min(desired, inherited)
    return desired


def scanner_as_limit(slither=False):
    """Node.js + WASM solc reserves >2 GiB virtual address space; bound safely."""
    desired = (32 if slither else 2) * 1024**3
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    for inherited in (soft, hard):
        if inherited != resource.RLIM_INFINITY:
            desired = min(desired, inherited)
    return desired


def limits(slither=False):
    cpu_seconds = 90 if slither else 45
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds))
    as_limit = scanner_as_limit(slither=slither) if slither else 2 * 1024**3
    resource.setrlimit(resource.RLIMIT_AS, (as_limit, as_limit))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024**2, 8 * 1024**2))
    nproc = scanner_nproc_limit()
    resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_bounded_scanner(command, timeout, preexec_fn):
    """Drain scanner pipes into bounded parent-owned files without raising child limits."""
    with tempfile.TemporaryFile() as captured:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   preexec_fn=preexec_fn)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ, 'stdout')
        selector.register(process.stderr, selectors.EVENT_READ, 'stderr')
        stderr = bytearray()
        output_bytes = 0
        output_limited = False
        started = time.monotonic()
        try:
            while selector.get_map():
                remaining = timeout - (time.monotonic() - started)
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                for key, _ in selector.select(min(remaining, 0.25)):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    if key.data == 'stdout':
                        output_bytes += len(chunk)
                        if output_bytes > MAX_SCANNER_OUTPUT_BYTES:
                            output_limited = True
                            break
                        captured.write(chunk)
                    elif len(stderr) < 65536:
                        stderr.extend(chunk[:65536 - len(stderr)])
                if output_limited:
                    break
            if output_limited:
                process.kill()
            remaining = max(0.01, timeout - (time.monotonic() - started))
            process.wait(timeout=remaining)
        except (subprocess.TimeoutExpired, OSError):
            process.kill()
            process.wait()
            raise
        finally:
            selector.close()
            if process.stdout and not process.stdout.closed:
                process.stdout.close()
            if process.stderr and not process.stderr.closed:
                process.stderr.close()
        captured.seek(0)
        return process.returncode, captured.read(), bytes(stderr), output_limited


def _prepare_slither_locked_imports(repository, source, sol_targets):
    """Materialize locked npm Solidity imports needed by Slither targets."""
    lock_path = repository / 'package-lock.json'
    if not lock_path.is_file() or lock_path.is_symlink():
        return
    try:
        if lock_path.stat().st_size > 4 * 1024 * 1024:
            return
        lock = json.loads(lock_path.read_bytes())
    except (OSError, ValueError):
        return
    packages = lock.get('packages')
    if lock.get('lockfileVersion') not in (2, 3) or not isinstance(packages, dict):
        return
    locked_pkgs = [k[13:] for k in packages if isinstance(k, str) and k.startswith('node_modules/') and k[13:]]
    if not locked_pkgs:
        return
    visited = set()
    queue = list(sol_targets[:24])
    raw_imports = set()
    import_re = re.compile(r'^\s*import\s+(?:[^"\';]*?\s+from\s+)?["\']([^"\']+)["\']\s*;', re.M)
    while queue and len(visited) < 256:
        rel = queue.pop(0)
        if rel in visited:
            continue
        visited.add(rel)
        f = source / rel
        if not f.is_file():
            continue
        try:
            text = f.read_text(errors='replace')[:256000]
        except OSError:
            continue
        for imp in import_re.findall(text):
            if imp.startswith('.'):
                try:
                    resolved = (f.parent / imp).resolve()
                    if resolved.is_relative_to(source) and resolved.is_file():
                        sub_rel = resolved.relative_to(source).as_posix()
                        if sub_rel not in visited:
                            queue.append(sub_rel)
                except OSError:
                    continue
            else:
                raw_imports.add(imp)
    missing = []
    for imp in sorted(raw_imports):
        if (repository / 'node_modules' / imp).is_file():
            continue
        if any(imp == pkg or imp.startswith(pkg + '/') for pkg in locked_pkgs):
            missing.append(imp)
    if not missing:
        return
    try:
        sys.path.insert(0, str(ROOT / 'scripts'))
        from source_dependencies import prepare_dependencies
        prepare_dependencies(repository, missing[:64])
    except Exception:
        return


def _append_repository_dependency_mounts(command, repository, source):
    """Bind optional repository dependencies only after creating read-only mount targets."""
    for name in ('node_modules', 'lib'):
        dependency = repository / name
        target = source / name
        if (dependency.is_dir() and not dependency.is_symlink()
                and dependency.resolve().is_relative_to(repository) and not target.exists()):
            # /repo is already bound read-only in bubblewrap. The mountpoint must
            # exist in the host-side source tree before bwrap attempts the nested bind.
            target.mkdir(parents=True, exist_ok=True)
            command.extend(['--ro-bind', str(dependency.resolve()), '/repo/' + name])


SOLC_CATALOG = [
    ('solc_0_4_18', (0, 4, 18)),
    ('solc_0_4',    (0, 4, 26)),
    ('solc_0_5',    (0, 5, 17)),
    ('solc_0_6',    (0, 6, 12)),
    ('solc_0_7',    (0, 7, 6)),
    ('solc_0_8_4',  (0, 8, 4)),
    ('solc_0_8_19', (0, 8, 19)),
    ('solc_0_8_20', (0, 8, 20)),
    ('solc_0_8_24', (0, 8, 24)),
    ('solc',        (0, 8, 30)),
]


def _satisfies_clause(ver, clause):
    c = clause.strip()
    if not c:
        return True
    m = re.match(r'^\^\s*(\d+)\.(\d+)(?:\.(\d+))?$', c)
    if m:
        t = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
        if ver < t:
            return False
        return (ver[0] == 0 and ver[1] == t[1]) if t[0] == 0 else (ver[0] == t[0])
    m = re.match(r'^~\s*(\d+)\.(\d+)(?:\.(\d+))?$', c)
    if m:
        t = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
        return ver[0] == t[0] and ver[1] == t[1] and ver[2] >= t[2]
    m = re.match(r'^(>=|<=|>|<|=)\s*(\d+)\.(\d+)(?:\.(\d+))?$', c)
    if m:
        op = m.group(1)
        t = (int(m.group(2)), int(m.group(3)), int(m.group(4) or 0))
        if op == '>=': return ver >= t
        if op == '<=': return ver <= t
        if op == '>':  return ver > t
        if op == '<':  return ver < t
        return ver == t
    m = re.match(r'^(\d+)\.(\d+)\.(\d+)$', c)
    if m:
        return ver == (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return True


def _satisfies_pragma(ver, pragma):
    branches = [b.strip() for b in pragma.split('||') if b.strip()]
    if not branches:
        return True
    for branch in branches:
        tokens = re.findall(r'(?:>=|<=|>|<|\^|~|=)?\s*\d+\.\d+(?:\.\d+)?', branch)
        if tokens and all(_satisfies_clause(ver, tok) for tok in tokens):
            return True
    return False


def detect_solc_pkg(source_text):
    """Return pinned reproduction-runtime solc package matching pragma (0.1.x - 0.8.30+)."""
    match = re.search(r'\bpragma\s+solidity\s+([^;]+);', source_text)
    pragma = match.group(1).strip() if match else ''
    if not pragma:
        if re.search(r'\b(?:throw\s*;|suicide\s*\(|sha3\s*\(|constant\s+returns\b)', source_text):
            return 'solc_0_4'
        return 'solc'
    matching = [pkg for pkg, ver in SOLC_CATALOG if _satisfies_pragma(ver, pragma)]
    if matching:
        return matching[-1]
    first = re.search(r'(\d+)\.(\d+)(?:\.(\d+))?', pragma)
    if first:
        maj, minor, patch = int(first.group(1)), int(first.group(2)), int(first.group(3) or 0)
        if maj == 0 and minor <= 3:
            return 'solc_0_4_18'
        same_minor = [(pkg, ver) for pkg, ver in SOLC_CATALOG if ver[0] == maj and ver[1] == minor]
        if same_minor:
            for pkg, ver in same_minor:
                if ver[2] >= patch:
                    return pkg
            return same_minor[-1][0]
    return 'solc'


def compiler_for_source(source_text, root=ROOT):
    """Choose the matching installed compiler for the target pragma (compat helper)."""
    pkg = detect_solc_pkg(source_text)
    if pkg != 'solc':
        candidate = root / 'scripts' / 'reproduction-runtime' / 'node_modules' / pkg / 'bin' / 'solcjs'
        if candidate.is_file():
            return str(candidate)
    fallback = root / '.venv-static' / 'solc-0.8.30'
    if fallback.is_file():
        return str(fallback)
    solc_js = root / 'scripts' / 'reproduction-runtime' / 'node_modules' / 'solc' / 'bin' / 'solcjs'
    return str(solc_js) if solc_js.is_file() else None


def _slither_severity(impact):
    norm = str(impact or '').strip().lower()
    if norm in ('high', 'critical'):
        return 'ERROR'
    if norm == 'medium':
        return 'WARNING'
    if norm in ('low', 'informational', 'optimization'):
        return 'INFO'
    return 'WARNING'


def analyze(repository, engine, target=None, targets=None):
    repository = Path(repository).resolve()
    runtime = ROOT / '.venv-static'
    binary = runtime / 'bin' / ('semgrep' if engine == 'semgrep' else 'slither')
    if not binary.is_file():
        return {'status': 'unavailable', 'reason': 'Run scripts/install-static-analysis.sh', 'leads': [], 'detectedLeads': 0, 'limitation': STATIC_LIMITATION}
    if not shutil.which('bwrap'):
        return {'status': 'blocked_no_sandbox', 'leads': [], 'detectedLeads': 0, 'limitation': STATIC_LIMITATION}
    paths = subprocess.check_output(['git', '-c', 'core.hooksPath=/dev/null', 'ls-files', '-z'], cwd=repository, timeout=10).decode().split('\0')
    with tempfile.TemporaryDirectory(prefix='static-leads-') as temporary:
        tmp_path = Path(temporary)
        source = tmp_path / 'source'
        source.mkdir()
        size = 0
        copied = 0
        skipped = 0
        for name in paths:
            if not name:
                continue
            path = repository / name
            if path.suffix.lower() not in ('.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.java', '.sol', '.vy', '.go', '.rs', '.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh'):
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(repository) or not path.is_file():
                continue
            count = path.stat().st_size
            if count > 256000 or size + count > 30 * 1024**2:
                skipped += 1
                continue
            size += count
            copied += 1
            dest = source / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, dest)
        # Preserve untracked declarative remappings if present
        repo_remappings = repository / 'remappings.txt'
        if repo_remappings.is_file() and not repo_remappings.is_symlink() and not (source / 'remappings.txt').exists():
            if repo_remappings.resolve().is_relative_to(repository) and repo_remappings.stat().st_size <= 256000:
                shutil.copyfile(repo_remappings, source / 'remappings.txt')

        base_command = ['bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--cap-drop', 'ALL', '--clearenv']
        for folder in ('/usr', '/bin', '/lib', '/lib64'):
            if Path(folder).exists():
                base_command += ['--ro-bind', folder, folder]
        interpreter = (runtime / 'bin' / 'python').resolve(strict=True)
        python_prefix = Path(sys.base_prefix).resolve()
        if not interpreter.is_relative_to(python_prefix):
            return {'status': 'unavailable', 'reason': 'Virtualenv interpreter is outside the Python installation', 'leads': [], 'detectedLeads': 0, 'limitation': STATIC_LIMITATION}
        if not any(python_prefix.is_relative_to(Path(folder)) for folder in ('/usr', '/bin', '/lib', '/lib64')):
            base_command += ['--ro-bind', str(python_prefix), str(python_prefix)]

        repro_runtime = ROOT / 'scripts' / 'reproduction-runtime'
        runtime_deps = repro_runtime / 'node_modules'
        node_bin = shutil.which('node')
        if runtime_deps.is_dir():
            base_command += ['--ro-bind', str(runtime_deps), '/runtime-node-modules']
        if repro_runtime.is_dir():
            base_command += ['--ro-bind', str(repro_runtime), '/repro-runtime']
        if node_bin:
            base_command += ['--ro-bind', str(Path(node_bin).resolve()), '/probe-node']

        wrapper_dir = tmp_path / 'solc-wrapper'
        wrapper_dir.mkdir()
        wrapper_bin = wrapper_dir / 'solc'
        wrapper_bin.write_text('#!/bin/sh\nexec /probe-node /repro-runtime/solc-cli.cjs "$@"\n', encoding='utf8')
        wrapper_bin.chmod(0o755)

        base_command += [
            '--ro-bind', str(runtime), str(runtime),
            '--ro-bind', str(source), '/repo',
        ]
        if engine == 'slither':
            pre_targets = []
            if targets is not None:
                if isinstance(targets, str):
                    try:
                        parsed = json.loads(targets)
                        if isinstance(parsed, list):
                            pre_targets = [t for t in parsed if isinstance(t, str)]
                    except ValueError:
                        pre_targets = []
                elif isinstance(targets, (list, tuple)):
                    pre_targets = [t for t in targets if isinstance(t, str)]
            elif target:
                pre_targets = [target]
            _prepare_slither_locked_imports(repository, source, pre_targets)
        _append_repository_dependency_mounts(base_command, repository, source)

        base_command += [
            '--ro-bind', str(wrapper_dir), '/solc-wrapper',
            '--ro-bind', str(ROOT / 'scripts/static-leads.yaml'), '/rules.yaml',
            '--ro-bind', str(ROOT / 'scripts/vendor/semgrep-rules'), '/vendor-rules',
            '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--dir', '/home',
            '--setenv', 'HOME', '/home',
            '--setenv', 'PATH', str(runtime / 'bin') + ':/solc-wrapper:/usr/bin:/bin',
            '--setenv', 'SEMGREP_SEND_METRICS', 'off',
            '--setenv', 'SEMGREP_ENABLE_VERSION_CHECK', '0',
            '--setenv', 'PYTHONNOUSERSITE', '1',
            '--chdir', '/repo',
        ]

        if engine == 'semgrep':
            command = [
                *base_command,
                str(binary),
                'scan', '--config', '/rules.yaml', '--config', '/vendor-rules',
                '--json', '--metrics=off', '--disable-version-check', '--jobs=1', '--max-memory=512', '--timeout=5', '/repo'
            ]
            try:
                returncode, raw, stderr, output_limited = run_bounded_scanner(command, 90, limits)
                diagnostic = stderr[:1000].decode('utf-8', errors='replace').strip() or raw[:1000].decode('utf-8', errors='replace').strip()
                if output_limited or len(raw) >= MAX_SCANNER_OUTPUT_BYTES:
                    return {
                        'status': 'partial', 'reason': 'Scanner JSON reached the 64 MiB output safety limit',
                        'leads': [], 'detectedLeads': 0,
                        'coverage': {'copiedFiles': copied, 'skippedSizeFiles': skipped,
                            'trackedPaths': len(paths), 'filesBeyondLimit': 0},
                        'limitation': STATIC_LIMITATION,
                    }
                try:
                    data = json.loads(raw)
                except ValueError:
                    return {
                        'status': 'failed', 'reason': 'Scanner returned no valid JSON',
                        'exitCode': returncode, 'diagnostic': diagnostic, 'leads': [],
                        'detectedLeads': 0, 'limitation': STATIC_LIMITATION,
                    }
            except (subprocess.TimeoutExpired, ValueError, OSError) as error:
                return {'status': 'failed', 'reason': type(error).__name__, 'leads': [], 'detectedLeads': 0, 'limitation': STATIC_LIMITATION}

            leads = []
            for item in data.get('results', []):
                leads.append({
                    'path': item.get('path', '').removeprefix('/repo/'),
                    'line': item.get('start', {}).get('line'),
                    'rule': item.get('check_id'),
                    'message': str(item.get('extra', {}).get('message', ''))[:300],
                    'severity': item.get('extra', {}).get('severity', 'INFO'),
                })
            leads = [
                lead for lead in leads
                if isinstance(lead['path'], str) and not Path(lead['path']).is_absolute()
                and '..' not in Path(lead['path']).parts and isinstance(lead['line'], int) and lead['line'] > 0
            ]
            leads.sort(key=lambda lead: ({'ERROR': 0, 'WARNING': 1}.get(lead.get('severity'), 2), lead['path'], lead['line']))
            coverage = {
                'copiedFiles': copied, 'skippedSizeFiles': skipped,
                'trackedPaths': len(paths), 'filesBeyondLimit': 0,
            }
            complete = returncode == 0 and not data.get('errors') and data.get('success', True)
            complete = complete and skipped == 0
            result_obj = {
                'status': 'completed' if complete else 'partial',
                'complete': False,
                'detectedLeads': len(leads),
                'coverage': coverage,
                'leads': leads,
                'limitation': STATIC_LIMITATION,
            }
            if data.get('errors'):
                result_obj['errors'] = [
                    str(e.get('message', e))[:240] if isinstance(e, dict) else str(e)[:240]
                    for e in data.get('errors', [])[:5]
                ]
            return result_obj

        # Slither engine
        raw_targets = []
        if targets is not None:
            if isinstance(targets, str):
                try:
                    parsed_targets = json.loads(targets)
                    if isinstance(parsed_targets, list):
                        raw_targets = [t for t in parsed_targets if isinstance(t, str)]
                except ValueError:
                    raw_targets = []
            elif isinstance(targets, (list, tuple)):
                raw_targets = [t for t in targets if isinstance(t, str)]
        elif target:
            raw_targets = [target]

        valid_targets = []
        for t in raw_targets:
            try:
                resolved_t = (source / t).resolve()
            except OSError:
                continue
            if not resolved_t.is_relative_to(source) or not resolved_t.is_file() or not t.endswith('.sol'):
                continue
            valid_targets.append(t)

        if not valid_targets:
            return {'status': 'unsupported_target', 'leads': [], 'detectedLeads': 0, 'limitation': STATIC_LIMITATION}

        leads = []
        completed_runs = 0
        unavailable_runs = 0
        failed_runs = 0
        all_clean = True
        last_error = None
        last_exit = None
        for t in valid_targets:
            target_text = (source / t).read_text(errors='replace')
            pkg = detect_solc_pkg(target_text)
            native_0_8_30 = runtime / 'solc-0.8.30'
            use_native = (pkg == 'solc' and native_0_8_30.is_file())
            has_shim = bool(node_bin and (repro_runtime / 'solc-cli.cjs').is_file() and (runtime_deps / pkg).is_dir())
            if not use_native and not has_shim:
                unavailable_runs += 1
                all_clean = False
                continue

            solc_path = str(native_0_8_30) if use_native else '/solc-wrapper/solc'
            env_args = ['--setenv', 'TOMEY_SOLC_PKG', pkg] if not use_native else []
            solc_extra_args = []
            if use_native:
                include_flags = ['--base-path', '/repo']
                allow_paths = ['/repo']
                if (repository / 'node_modules').is_dir():
                    include_flags += ['--include-path', '/repo/node_modules']
                    allow_paths.append('/repo/node_modules')
                if (repository / 'lib').is_dir():
                    include_flags += ['--include-path', '/repo/lib']
                    allow_paths.append('/repo/lib')
                include_flags += ['--allow-paths', ','.join(allow_paths)]
                solc_extra_args = ['--solc-args', ' '.join(include_flags)]
                remap_list = []
                remap_file = source / 'remappings.txt'
                if remap_file.is_file():
                    for line in remap_file.read_text(errors='replace').splitlines():
                        line = line.strip()
                        if line and not line.startswith('#') and '=' in line:
                            prefix, tgt = line.split('=', 1)
                            tgt_clean = tgt.lstrip('./')
                            remap_list.append(f'{prefix}=/repo/{tgt_clean}')
                if (repository / 'lib').is_dir() and not remap_list:
                    try:
                        for child in sorted((repository / 'lib').iterdir()):
                            if not child.is_dir():
                                continue
                            if (child / 'contracts').is_dir():
                                remap_list.append(f'{child.name}/=/repo/lib/{child.name}/contracts/')
                                if child.name == 'openzeppelin-contracts':
                                    remap_list.append(f'@openzeppelin/contracts/=/repo/lib/{child.name}/contracts/')
                                elif child.name == 'openzeppelin-contracts-upgradeable':
                                    remap_list.append(f'@openzeppelin/contracts-upgradeable/=/repo/lib/{child.name}/contracts/')
                            elif (child / 'src').is_dir():
                                remap_list.append(f'{child.name}/=/repo/lib/{child.name}/src/')
                    except OSError:
                        pass
                if remap_list:
                    solc_extra_args += ['--solc-remaps', ' '.join(remap_list)]

            command = [
                *base_command,
                *env_args,
                str(binary),
                '/repo/' + t,
                '--compile-force-framework', 'solc',
                '--solc', solc_path,
                *solc_extra_args,
                '--json', '-',
                '--disable-color',
            ]
            try:
                returncode, raw, stderr, output_limited = run_bounded_scanner(
                    command, 45, lambda: limits(slither=True))
                diagnostic = stderr[:1000].decode('utf-8', errors='replace').strip() or raw[:1000].decode('utf-8', errors='replace').strip()
                if output_limited or len(raw) >= MAX_SCANNER_OUTPUT_BYTES:
                    failed_runs += 1
                    all_clean = False
                    last_error = 'Slither JSON reached the 64 MiB output safety limit'
                    last_exit = returncode
                    continue
                try:
                    data = json.loads(raw)
                except ValueError:
                    failed_runs += 1
                    all_clean = False
                    last_error = diagnostic
                    last_exit = returncode
                    continue
            except (subprocess.TimeoutExpired, ValueError, OSError) as error:
                failed_runs += 1
                all_clean = False
                last_error = type(error).__name__
                continue

            completed_runs += 1
            if returncode != 0 or data.get('errors') or not data.get('success', True):
                all_clean = False
            for item in data.get('results', {}).get('detectors', []):
                sev = _slither_severity(item.get('impact'))
                for element in item.get('elements', []):
                    mapping = element.get('source_mapping', {})
                    rel_path = str(mapping.get('filename_relative') or mapping.get('filename_absolute') or '').removeprefix('/repo/')
                    if not rel_path:
                        rel_path = t
                    leads.append({
                        'path': rel_path,
                        'line': (mapping.get('lines') or [0])[0],
                        'rule': item.get('check'),
                        'message': str(item.get('description', ''))[:300],
                        'severity': sev,
                    })

        if completed_runs == 0:
            if unavailable_runs > 0 and failed_runs == 0:
                return {'status': 'unavailable_compiler', 'reason': 'No installed solc matches the target pragma', 'leads': [], 'detectedLeads': 0, 'limitation': STATIC_LIMITATION}
            return {
                'status': 'failed',
                'reason': 'Scanner returned no valid JSON',
                **({'exitCode': last_exit} if last_exit is not None else {}),
                **({'diagnostic': last_error} if last_error else {}),
                'leads': [],
                'detectedLeads': 0,
                'limitation': STATIC_LIMITATION,
            }

        seen = set()
        deduped = []
        for lead in leads:
            if not (isinstance(lead['path'], str) and not Path(lead['path']).is_absolute()
                    and '..' not in Path(lead['path']).parts and isinstance(lead['line'], int) and lead['line'] > 0):
                continue
            key = (lead['path'], lead['line'], lead['rule'])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(lead)
        deduped.sort(key=lambda lead: ({'ERROR': 0, 'WARNING': 1}.get(lead.get('severity'), 2), lead['path'], lead['line']))
        return {
            'status': 'completed' if all_clean and skipped == 0 else 'partial',
            'complete': False,
            'detectedLeads': len(deduped),
            'coverage': {
                'copiedFiles': copied, 'skippedSizeFiles': skipped,
                'trackedPaths': len(paths), 'filesBeyondLimit': 0,
            },
            'leads': deduped,
            'limitation': STATIC_LIMITATION,
        }


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--repository', required=True)
    parser.add_argument('--engine', choices=['semgrep', 'slither'], required=True)
    parser.add_argument('--target')
    parser.add_argument('--targets')
    args = parser.parse_args()
    print(json.dumps(analyze(args.repository, args.engine, args.target, args.targets)))
