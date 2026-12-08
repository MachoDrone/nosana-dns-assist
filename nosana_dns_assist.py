#!/usr/bin/env python3
"""Nosana DNS Assist: temporary, continuous DNS retry assistance.
Community-maintained. No proven repair or vendor endorsement is implied.
"""
import argparse
import base64
import ctypes
import concurrent.futures
import datetime
import ipaddress
import math
import shutil
import fcntl
import hashlib
import json
import os
import pathlib
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zlib

VERSION = '0.2.0'
SERVICE_UNIT = 'nosana-dns-assist.service'
SERVICE_BOOTSTRAP = ('import sys,zlib;'
                     'b=zlib.decompress(sys.stdin.buffer.read(2000001));'
                     'exec(compile(b,"<nosana-dns-assist-service>","exec"))')
PROBE_LIMITS = {'dnsQueryMs': 6500, 'processMs': 16000, 'outerSeconds': 20}
MARKER = '# Temporary nosana-dns-retry-trial; original file is underneath this mount.'
NATIVE_CLIENT = '/var/lib/nosana/runtime/current/bin/podman'
NATIVE_SOCKET = '/run/nosana/podman/podman.sock'
NATIVE_COMMAND = [NATIVE_CLIENT, '--remote', '--url', 'unix://' + NATIVE_SOCKET]
LIBC = ctypes.CDLL(None, use_errno=True)
LIBC.setns.argtypes = [ctypes.c_int, ctypes.c_int]
LIBC.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                       ctypes.c_ulong, ctypes.c_void_p]
LIBC.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]


def checked(result):
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def process_start(pid):
    return pathlib.Path('/proc', str(pid), 'stat').read_text().rsplit(')', 1)[1].split()[19]


def namespace_id(pid):
    s = os.stat('/proc/%d/ns/mnt' % pid)
    return s.st_dev, s.st_ino


def nspids(pid):
    for line in pathlib.Path('/proc', str(pid), 'status').read_text().splitlines():
        if line.startswith('NSpid:'):
            return list(map(int, line.split()[1:]))
    raise RuntimeError('Kernel does not expose PID namespace identity')


def transform(original):
    text = original.decode('utf-8')
    if MARKER in text:
        raise RuntimeError('A retry trial is already mounted')
    output = []
    for line in text.splitlines(keepends=True):
        match = re.match(r'^(\s*)options(?:\s|$)', line)
        if not match:
            output.append(line)
            continue
        body = line[match.end():].rstrip('\r\n')
        comment = re.search(r'(^|\s)([#;].*)', body)
        suffix = comment.group(2) if comment else ''
        words = (body[:comment.start()] if comment else body).split()
        if 'no-reload' in words:
            raise RuntimeError('Resolver no-reload option prevents a valid live trial')
        words = [w for w in words if not w.startswith(('timeout:', 'attempts:'))]
        if words:
            output.append(match.group(1) + 'options ' + ' '.join(words) +
                          (' ' + suffix if suffix else '') + '\n')
        elif suffix:
            output.append(match.group(1) + suffix + '\n')
    result = ''.join(output)
    if result and not result.endswith('\n'):
        result += '\n'
    return (result + MARKER + '\noptions timeout:2 attempts:5\n').encode('utf-8')


def proc_text(proc_fd, relative):
    fd = os.open(relative, os.O_RDONLY, dir_fd=proc_fd)
    with os.fdopen(fd) as source:
        return source.read()


def mounts(proc_fd):
    entries = []
    for line in proc_text(proc_fd, '%d/mountinfo' % os.getpid()).splitlines():
        fields = line.split()
        separator = fields.index('-')
        entries.append({'id': int(fields[0]), 'path': fields[4],
                        'propagation': fields[6:separator]})
    return entries


def visible_mount_id(proc_fd, path='/etc/resolv.conf'):
    fd = os.open(path, os.O_RDONLY)
    try:
        text = proc_text(proc_fd, '%d/fdinfo/%d' % (os.getpid(), fd))
        return int(next(line.split()[1] for line in text.splitlines()
                        if line.startswith('mnt_id:')))
    finally:
        os.close(fd)


def receive(channel, timeout):
    channel.settimeout(timeout)
    data = channel.recv(32768)
    if not data:
        raise RuntimeError('Namespace worker closed without a result')
    return json.loads(data)


def send(channel, value):
    channel.sendall(json.dumps(value, separators=(',', ':')).encode())


class NamespaceOverlay:
    """Internal helper; CLI additionally verifies the wrapper/container mapping."""

    def __init__(self, pid, expected_start=None, forbidden_namespaces=()):
        if os.geteuid() != 0:
            raise RuntimeError('Run with sudo/root; no changes made')
        self.pid = int(pid)
        self.start_time = process_start(self.pid)
        if expected_start is not None and self.start_time != expected_start:
            raise RuntimeError('Target PID changed during discovery')
        self.namespace = namespace_id(self.pid)
        if self.namespace in (namespace_id(os.getpid()), *forbidden_namespaces):
            raise RuntimeError('Refusing host or wrapper mount namespace')
        self.ns_fd = os.open('/proc/%d/ns/mnt' % self.pid, os.O_RDONLY)
        self.root_fd = os.open('/proc/%d/root' % self.pid, os.O_RDONLY | os.O_DIRECTORY)
        self.proc_fd = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY)
        root = os.fstat(self.root_fd)
        self.root_identity = root.st_dev, root.st_ino
        self.worker = None
        self.channel = None
        self.lock_fd = None
        self.result = None
        if not self.identity_alive():
            self._release()
            raise RuntimeError('Target changed while capturing namespace handles')

    def identity_alive(self):
        try:
            root = os.stat('/proc/%d/root' % self.pid)
            return (process_start(self.pid) == self.start_time and
                    namespace_id(self.pid) == self.namespace and
                    (root.st_dev, root.st_ino) == self.root_identity)
        except (FileNotFoundError, ProcessLookupError):
            return False

    def check_active(self, active):
        """Verify the original target still sees our exact temporary file."""
        if not self.identity_alive():
            raise RuntimeError('Original target namespace changed')
        fd = os.open('/proc/%d/root/etc/resolv.conf' % self.pid, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 65536:
                raise RuntimeError('Active resolver file is unsupported')
            data = os.read(fd, 65537)
            info = pathlib.Path('/proc/self/fdinfo/%d' % fd).read_text()
            mount_id = int(next(line.split()[1] for line in info.splitlines()
                                if line.startswith('mnt_id:')))
            if mount_id != active['overlayMountId'] or digest(data) != active['trialSha256']:
                raise RuntimeError('Temporary resolver overlay changed')
        finally:
            os.close(fd)
        if not self.identity_alive():
            raise RuntimeError('Original target namespace changed during verification')

    def _release(self):
        for name in ('ns_fd', 'root_fd', 'proc_fd', 'lock_fd'):
            fd = getattr(self, name, None)
            if fd is not None:
                os.close(fd)
                setattr(self, name, None)

    def start(self):
        if self.worker is not None:
            raise RuntimeError('This overlay has already started')
        # /run is runtime state; do not unlink a lock inode while another process
        # could be opening it. The empty lock file disappears on host reboot.
        name = '/run/lock/nosana-dns-retry-%d.lock' % self.namespace[1]
        self.lock_fd = os.open(name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        lock = os.fstat(self.lock_fd)
        if not stat.S_ISREG(lock.st_mode) or lock.st_uid != 0 or lock.st_nlink != 1:
            raise RuntimeError('Unsafe runtime lock file')
        fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        if not self.identity_alive():
            parent.close(); child.close()
            raise RuntimeError('Target changed before activation')
        self.worker = os.fork()
        if self.worker == 0:
            parent.close()
            self._worker(child)
            os._exit(0)
        child.close()
        self.channel = parent
        try:
            result = receive(parent, 15)
            if result.get('event') != 'active':
                self.result = result
                raise RuntimeError(result.get('error', 'Overlay activation failed'))
            return result
        except BaseException:
            self.close()
            raise

    def _worker(self, channel):
        stop = [False]
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(sig, lambda *_: stop.__setitem__(0, True))
        overlay_id = None
        mount_applied = False
        original_id = None
        original_hash = None
        source_name = None
        result = None
        try:
            checked(LIBC.setns(self.ns_fd, 0))
            os.fchdir(self.root_fd)
            os.chroot('.')
            os.chdir('/')
            initial = mounts(self.proc_fd)
            if any(any(field.startswith(('shared:', 'master:', 'propagate_from:'))
                       for field in mount['propagation']) for mount in initial):
                raise RuntimeError('Namespace has non-private mount propagation')
            original_id = visible_mount_id(self.proc_fd)
            original_mount = next((m for m in initial if m['id'] == original_id), None)
            if not original_mount or original_mount['path'] != '/etc/resolv.conf':
                raise RuntimeError('Resolver is not a distinct managed file mount')
            original_fd = os.open('/etc/resolv.conf', os.O_RDONLY | os.O_NOFOLLOW)
            try:
                metadata = os.fstat(original_fd)
                if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 65536:
                    raise RuntimeError('Unsupported resolver file')
                original = os.read(original_fd, 65537)
                replacement = transform(original)
                original_hash = digest(original)
            finally:
                os.close(original_fd)
            fd, source_name = tempfile.mkstemp(prefix='.nosana-dns-retry-', dir='/tmp')
            try:
                os.fchmod(fd, stat.S_IMODE(metadata.st_mode))
                os.fchown(fd, metadata.st_uid, metadata.st_gid)
                with os.fdopen(fd, 'wb') as source:
                    source.write(replacement)
                    source.flush()
                    os.fsync(source.fileno())
                if stop[0]:
                    raise RuntimeError('Interrupted before activation')
                if (visible_mount_id(self.proc_fd) != original_id or
                        digest(pathlib.Path('/etc/resolv.conf').read_bytes()) != original_hash):
                    raise RuntimeError('Resolver changed before activation')
                checked(LIBC.mount(os.fsencode(source_name), b'/etc/resolv.conf', None, 4096, None))
                mount_applied = True
                candidate_id = visible_mount_id(self.proc_fd)
                if candidate_id == original_id:
                    raise RuntimeError('Bind mount did not create a new mount identity')
                overlay_id = candidate_id
            finally:
                if source_name is not None:
                    os.unlink(source_name)
                    source_name = None
            if digest(pathlib.Path('/etc/resolv.conf').read_bytes()) != digest(replacement):
                raise RuntimeError('Mounted resolver verification failed')
            send(channel, {'event': 'active', 'targetPid': self.pid,
                           'namespace': self.namespace[1], 'originalMountId': original_id,
                           'overlayMountId': overlay_id, 'originalSha256': original_hash,
                           'trialSha256': digest(replacement),
                           'options': 'timeout:2 attempts:5',
                           'daemonAdoption': 'unverified; existing workers may not reload'})
            channel.settimeout(0.5)
            while not stop[0]:
                try:
                    message = channel.recv(1024)
                    if not message or message == b'STOP':
                        break
                except socket.timeout:
                    pass
            result = {'event': 'restored'}
        except BaseException as exc:
            result = {'event': 'error', 'error': str(exc)}
        finally:
            if source_name is not None:
                try:
                    os.unlink(source_name)
                except OSError:
                    pass
            if overlay_id is not None:
                try:
                    if visible_mount_id(self.proc_fd) != overlay_id:
                        raise RuntimeError('Another mount is now visible; refusing to unmount it')
                    checked(LIBC.umount2(b'/etc/resolv.conf', 0))
                    current_id = visible_mount_id(self.proc_fd)
                    if current_id != original_id:
                        raise RuntimeError('Underlying mount identity differs after unmount')
                    result['restorationVerified'] = True
                    result['restoredMountId'] = current_id
                    result['originalBytesUnchanged'] = digest(pathlib.Path('/etc/resolv.conf').read_bytes()) == original_hash
                except BaseException as exc:
                    result = {'event': 'cleanup_error', 'error': str(exc),
                              'overlayMountId': overlay_id,
                              'recovery': 'The original namespace must release this overlay; host reboot removes it.'}
            elif mount_applied:
                result = {'event': 'cleanup_error',
                          'error': 'Mount succeeded but its identity could not be established; refusing a blind unmount',
                          'recovery': 'Cleanup is unconfirmed; host reboot removes the runtime overlay.'}
            else:
                result['changes'] = 'none'
            try:
                send(channel, result)
            except OSError:
                # Parent exit still caused cleanup; no surviving recipient.
                pass
            channel.close()

    def close(self):
        if self.channel is not None:
            try:
                try:
                    self.channel.sendall(b'STOP')
                except OSError:
                    pass  # A signaled worker may already have queued restoration.
                deadline = time.monotonic() + 15
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError('Namespace cleanup deadline exceeded')
                    result = receive(self.channel, remaining)
                    if result.get('event') == 'active':
                        continue  # Activation may have arrived after start() timed out.
                    if result.get('event') not in ('restored', 'error', 'cleanup_error'):
                        raise RuntimeError('Unexpected namespace cleanup result')
                    self.result = result
                    break
            except (OSError, RuntimeError) as exc:
                if self.result is None:
                    self.result = {'event': 'cleanup_unconfirmed', 'error': str(exc)}
            finally:
                self.channel.close()
                self.channel = None
        if self.worker:
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                done, _ = os.waitpid(self.worker, os.WNOHANG)
                if done:
                    self.worker = None
                    break
                time.sleep(0.05)
        self._release()
        return self.result or {'event': 'inactive', 'changes': 'none'}


def command(args):
    result = subprocess.run(args, capture_output=True, text=True, timeout=8)
    if result.returncode:
        raise RuntimeError('Runtime command failed (exit %d)' % result.returncode)
    return result.stdout.strip()


def discover(wrapper):
    outer = command(['docker', 'inspect', wrapper, '--format',
                     '{{.Id}}|{{.State.Running}}|{{.State.Pid}}|{{.Config.Image}}']).split('|')
    if len(outer) != 4 or outer[1] != 'true' or not outer[3].startswith(('nosana/podman:', 'nosana/podman@')):
        raise RuntimeError('Selected wrapper is not a running nosana/podman image')
    wrapper_id, _, wrapper_pid, _ = outer
    wrapper_pid = int(wrapper_pid)
    inner = command(['docker', 'exec', wrapper_id, 'podman', 'inspect', 'nosana-node',
                     '--format', '{{.Id}}|{{.State.Status}}|{{.State.Pid}}']).split('|')
    if len(inner) != 3 or inner[1] != 'running':
        raise RuntimeError('Inner nosana-node is not running')
    inner_id, _, inner_pid = inner
    inner_pid = int(inner_pid)
    offset = len(nspids(wrapper_pid)) - 1
    candidates = []
    for row in command(['docker', 'top', wrapper_id, '-eo', 'pid']).splitlines()[1:]:
        pid = int(row.strip())
        try:
            ids = nspids(pid)
            if len(ids) == offset + 2 and ids[offset] == inner_pid and ids[-1] == 1:
                candidates.append((pid, process_start(pid)))
        except (FileNotFoundError, ProcessLookupError):
            pass
    if len(candidates) != 1:
        raise RuntimeError('Cannot uniquely map the inner node to its host PID')
    pid, start = candidates[0]
    check_res_options(pid)
    return {'wrapper': wrapper, 'wrapperId': wrapper_id, 'wrapperPid': wrapper_pid,
            'nodeId': inner_id, 'pid': pid, 'start': start}


def check_res_options(pid):
    environ = pathlib.Path('/proc', str(pid), 'environ').read_bytes().split(b'\0')
    if any(value.startswith(b'RES_OPTIONS=') and value != b'RES_OPTIONS=' for value in environ):
        raise RuntimeError('Existing RES_OPTIONS may override this trial')


def native_identity():
    binary = pathlib.Path(NATIVE_CLIENT).resolve(strict=True)
    info = binary.stat()
    if (not str(binary).startswith('/var/lib/nosana/runtime/') or
            not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
            info.st_mode & 0o022 or not info.st_mode & 0o111):
        raise RuntimeError('Unsafe or unexpected Nosana-managed Podman executable')
    endpoint = os.stat(NATIVE_SOCKET, follow_symlinks=False)
    if not stat.S_ISSOCK(endpoint.st_mode) or endpoint.st_uid != 0:
        raise RuntimeError('Expected root-owned native Podman socket is unavailable')
    state = dict(line.split('=', 1) for line in command([
        'systemctl', 'show', 'nosana-podman.service',
        '--property=ActiveState,MainPID']).splitlines() if '=' in line)
    service_pid = int(state.get('MainPID', '0'))
    if state.get('ActiveState') != 'active' or service_pid <= 1:
        raise RuntimeError('Nosana native Podman service is not active')
    executable = os.stat('/proc/%d/exe' % service_pid)
    if (executable.st_dev, executable.st_ino) != (info.st_dev, info.st_ino):
        raise RuntimeError('Native service executable differs from the managed client')
    return {'servicePid': service_pid, 'serviceStart': process_start(service_pid),
            'binary': str(binary), 'binaryIdentity': (info.st_dev, info.st_ino),
            'socketIdentity': (endpoint.st_dev, endpoint.st_ino)}


def discover_native():
    identity = native_identity()
    inner = command(NATIVE_COMMAND + ['inspect', 'nosana-node', '--format',
                    '{{.Id}}|{{.State.Status}}|{{.State.Pid}}']).split('|')
    if len(inner) != 3 or inner[1] != 'running' or not re.fullmatch(r'[0-9a-f]{64}', inner[0]):
        raise RuntimeError('Native nosana-node is not an identified running container')
    pid = int(inner[2])
    start = process_start(pid)
    if nspids(pid) != [pid, 1]:
        raise RuntimeError('Native node PID is not an isolated container init on this host')
    check_res_options(pid)
    if native_identity() != identity or process_start(pid) != start:
        raise RuntimeError('Native service or node changed during discovery')
    return {'nodeId': inner[0], 'pid': pid, 'start': start, 'nativeIdentity': identity}



NODE_PROBE = "\nconst dns = require('node:dns'); const fs = require('node:fs'); const https = require('node:https');\nconst mode=process.argv[1]; const candidates=JSON.parse(process.argv[2]); const limits=JSON.parse(process.argv[3]);\nconst deadline=Number(process.argv[4]);\nif(!(deadline>Date.now())){console.log(JSON.stringify({utc:new Date().toISOString(),mode,kind:'probe_deadline',ok:false,code:'EXPIRED_BEFORE_START'}));process.exit(2);}\nconst names=['host-manager.k8s.prd.nos.ci','node.k8s.prd.nos.ci','example.com'];\nconst resolv=fs.readFileSync('/etc/resolv.conf','utf8');\nconst bridge=[...resolv.matchAll(/^nameserver\\s+(\\S+)/gm)].map(x=>x[1]);\nconst records=[]; const resolvers=[]; const sockets=[];\nfunction emit(r){records.push(r);console.log(JSON.stringify(r));}\nasync function measured(kind,name,server,fn){const t=performance.now();const utc=new Date().toISOString();try{let value=await fn();emit({utc,mode,kind,name,server,ms:performance.now()-t,ok:true,value});return value;}catch(e){emit({utc,mode,kind,name,server,ms:performance.now()-t,ok:false,code:e.code||e.name});}}\nfunction lookup(name){return dns.promises.lookup(name,{all:true});}\nfunction query(server,type,name){const r=new dns.promises.Resolver({timeout:limits.dnsQueryMs,tries:1});r.setServers([server]);resolvers.push(r);return type==='A'?r.resolve4(name,{ttl:true}):r.resolve6(name,{ttl:true});}\nfunction request(name,pinned){return new Promise((resolve,reject)=>{const t=performance.now();let timing={};\n const req=https.get({hostname:name,path:'/',servername:name,agent:false,timeout:5500,...(pinned?{lookup:(_host,opts,cb)=>opts?.all?cb(null,[{address:pinned,family:4}]):cb(null,pinned,4)}:{})},res=>{resolve({status:res.statusCode,pinned:pinned||null,remote:res.socket.remoteAddress,...timing});res.destroy();});\n sockets.push(req);req.on('socket',s=>{s.on('lookup',()=>timing.dnsMs=performance.now()-t);s.on('connect',()=>timing.tcpMs=performance.now()-t);s.on('secureConnect',()=>timing.tlsMs=performance.now()-t);});req.on('timeout',()=>req.destroy(Object.assign(Error('HTTPS deadline'),{code:'HTTPS_TIMEOUT'})));req.on('error',reject);\n const timer=setTimeout(()=>req.destroy(Object.assign(Error('HTTPS deadline'),{code:'HTTPS_TIMEOUT'})),6500);req.on('close',()=>clearTimeout(timer));\n});}\nconst hard=setTimeout(()=>{emit({utc:new Date().toISOString(),mode,kind:'probe_deadline',ok:false,code:'PROCESS_DEADLINE'});for(const r of resolvers)r.cancel();for(const s of sockets)s.destroy();process.exit(2);},Math.max(1,Math.min(limits.processMs,deadline-Date.now())));\n(async()=>{\n emit({utc:new Date().toISOString(),mode,kind:'identity',node:process.version,glibc:process.report.getReport().header.glibcVersionRuntime||null,resolver:bridge,resOptions:process.env.RES_OPTIONS||null,deadlineEpochMs:deadline});\n // Both comparison children perform exactly the same OS-lookup workload.\n const jobs=mode==='path'?[]:names.map(name=>measured('os_lookup',name,null,()=>lookup(name)));\n if(mode==='path'){\n  for(const server of [...new Set([...bridge,...candidates])])for(const name of names)for(const type of ['A','AAAA'])jobs.push(measured('dns_'+type,name,server,()=>query(server,type,name)));\n  jobs.push(measured('https_normal',names[0],null,()=>request(names[0])));\n  // Pinned address comes from a completed direct query to a resolver candidate.\n  // Its later start is recorded; it is not a simultaneous control for that query.\n  jobs.push((async()=>{const answer=await measured('pin_lookup',names[0],candidates[0]||bridge[0],()=>query(candidates[0]||bridge[0],'A',names[0]));if(answer?.length)await measured('https_pinned',names[0],answer[0].address,()=>request(names[0],answer[0].address));})());\n }\n await Promise.all(jobs);clearTimeout(hard);for(const r of resolvers)r.cancel();for(const s of sockets)s.destroy();process.exit(0);\n})().catch(e=>{emit({utc:new Date().toISOString(),mode,kind:'probe_error',code:e.code||e.name,ok:false});process.exit(2);});\n"


# Only structured, allowlisted evidence is retained. Raw logs never enter reports.
FIXED_NAMES = {'host-manager.k8s.prd.nos.ci', 'node.k8s.prd.nos.ci', 'example.com'}
LOG_LIMIT = 1024 * 1024
MAX_LOG_LINE = 65536
ERROR_CODES = {'EAI_AGAIN', 'ENOTFOUND', 'ETIMEOUT', 'ETIMEDOUT', 'ENODATA',
               'ECONNREFUSED', 'ECONNRESET', 'ENETUNREACH', 'EHOSTUNREACH',
               'ECANCELLED', 'ESERVFAIL', 'EREFUSED', 'EBADRESP', 'EFORMERR',
               'ENOTIMP', 'EOF', 'HTTPS_TIMEOUT', 'PROCESS_DEADLINE',
               'EXPIRED_BEFORE_START', 'ERR_TLS_CERT_ALTNAME_INVALID',
               'CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE'}


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def parse_timestamp(value):
    try:
        # Kubernetes log timestamps use nanoseconds; Python 3.10 accepts only
        # millisecond or microsecond fractions. Normalize without rounding so
        # an event cannot move into the next second or comparison phase.
        match = re.fullmatch(r'(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.([0-9]+))?(Z|[+-]\d\d:\d\d)', value)
        if match is None:
            return None
        fraction = '.' + match[2][:6].ljust(6, '0') if match[2] else ''
        zone = '+00:00' if match[3] == 'Z' else match[3]
        dt = datetime.datetime.fromisoformat(match[1] + fraction + zone)
        if dt.tzinfo is None:
            return None
        return dt.astimezone(datetime.timezone.utc).isoformat()
    except (ValueError, TypeError, AttributeError):
        return None


def parse_log_line(line, source):
    """Return at most one sanitized matching record, never the input text."""
    line = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', line)
    match = re.match(r'^(\d{4}-\d\d-\d\dT\S+)', line)
    stamp = parse_timestamp(match.group(1)) if match else None
    if stamp is None:
        return None
    patterns = (
        ('error', 'dns_error', r'\b(?:EAI_AGAIN|ENOTFOUND)\b|lookup[^\n]*(?:i/o timeout|no such host)'),
        ('error', 'connect_timeout', r'\b(?:UND_ERR_CONNECT_TIMEOUT|ConnectTimeoutError)\b|Connect Timeout Error'),
        ('error', 'manager_unreachable', r'HostManagerUnreachableError'),
        ('error', 'frpc_connection', r'login to server failed|connect to server error|dial tcp[^\n]*(?:timeout|refused|unreachable)'),
        ('error', 'connection_reset', r'\b(?:ECONNRESET|EHOSTUNREACH|ENETUNREACH)\b'),
        ('error', 'request_failed', r'fetch failed|Error requesting market|heartbeat[^\n]*(?:error|failed)'),
        ('transition', 'job_finished', r'job-finishing-success|job-finished-success'),
        ('transition', 'job_failed', r'job-finishing-failed|job-finishing-error'),
        ('transition', 'market_queued', r'queue-success|queue success|market-queued|successfully (?:joined|entered)[^\n]*queue'),
        ('transition', 'job_started', r'job-starting|job-running|job-started'),
    )
    for kind, category, expression in patterns:
        if re.search(expression, line, re.IGNORECASE):
            return {'utc': stamp, 'source': source, 'kind': kind, 'category': category}
    return None


class LogCursor:
    """A bounded append cursor. Rotation, truncation and missing bytes are explicit."""

    def __init__(self, path, source):
        self.path = pathlib.Path(path)
        self.source = source
        self.identity = None
        self.offset = 0
        self.anchor = b''
        self.partial = b''
        self.skip_partial = False
        self.available = False

    def _open(self):
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            os.close(fd)
            raise RuntimeError('Log is not a regular file')
        return fd, metadata

    def _issue(self, category, **fields):
        return {'source': self.source, 'category': category, **fields}

    def prime(self):
        """Start at EOF; existing errors are not counted as a live baseline."""
        try:
            fd, info = self._open()
            try:
                self.identity = (info.st_dev, info.st_ino)
                self.offset = info.st_size
                os.lseek(fd, max(0, self.offset - 64), os.SEEK_SET)
                self.anchor = os.read(fd, min(64, self.offset))
                if info.st_size:
                    os.lseek(fd, -1, os.SEEK_END)
                    self.skip_partial = os.read(fd, 1) != b'\n'
                self.available = True
            finally:
                os.close(fd)
            return []
        except (OSError, RuntimeError):
            self.available = False
            return [self._issue('unavailable')]

    def poll(self):
        events, issues = [], []
        try:
            fd, info = self._open()
            try:
                identity = (info.st_dev, info.st_ino)
                if self.identity is None:
                    # A source unavailable at startup has an unknown prior interval.
                    issues.append(self._issue('gap'))
                    self.offset = 0
                    self.partial = b''
                elif identity != self.identity:
                    issues.append(self._issue('rotated'))
                    self.offset = 0
                    self.partial = b''
                    self.skip_partial = False
                elif info.st_size < self.offset:
                    issues.append(self._issue('truncated'))
                    self.offset = 0
                    self.partial = b''
                    self.skip_partial = False
                elif self.anchor:
                    # A copy-truncate logger may regrow beyond the last offset
                    # before the next poll. Check the retained boundary too.
                    os.lseek(fd, self.offset - len(self.anchor), os.SEEK_SET)
                    if os.read(fd, len(self.anchor)) != self.anchor:
                        issues.append(self._issue('truncated'))
                        self.offset = 0
                        self.partial = b''
                        self.skip_partial = False
                if not self.available and self.identity is not None:
                    issues.append(self._issue('gap'))
                self.identity = identity
                if info.st_size - self.offset > LOG_LIMIT:
                    skipped = info.st_size - self.offset - LOG_LIMIT
                    issues.append(self._issue('gap', skippedBytes=skipped))
                    self.offset = info.st_size - LOG_LIMIT
                    self.partial = b''
                    self.skip_partial = True
                os.lseek(fd, self.offset, os.SEEK_SET)
                data = os.read(fd, LOG_LIMIT)
                self.offset += len(data)
                os.lseek(fd, max(0, self.offset - 64), os.SEEK_SET)
                self.anchor = os.read(fd, min(64, self.offset))
                self.available = True
            finally:
                os.close(fd)
        except (OSError, RuntimeError):
            self.available = False
            return [], [self._issue('unavailable')]
        if self.skip_partial:
            boundary = data.find(b'\n')
            if boundary < 0:
                return [], issues
            data = data[boundary + 1:]
            self.skip_partial = False
        chunks = (self.partial + data).split(b'\n')
        self.partial = chunks.pop()
        if len(self.partial) > MAX_LOG_LINE:
            self.partial = b''
            self.skip_partial = True
            issues.append(self._issue('oversized_line'))
        for line in chunks:
            if len(line) > MAX_LOG_LINE:
                issues.append(self._issue('oversized_line'))
                continue
            event = parse_log_line(line.decode('utf-8', errors='replace'), self.source)
            if event:
                events.append(event)
        return events, issues


def choose_layout(wrappers, native_present, wrapper=None, native=False):
    if wrapper is not None and native:
        raise RuntimeError('Choose either --wrapper or --native')
    if wrapper is not None:
        if wrapper not in wrappers:
            raise RuntimeError('Requested wrapper is not an identified running Nosana wrapper')
        return 'classic', wrapper
    if native:
        if not native_present:
            raise RuntimeError('The managed native Nosana runtime is unavailable')
        return 'native', None
    choices = [('classic', item) for item in wrappers]
    if native_present:
        choices.append(('native', None))
    if len(choices) != 1:
        raise RuntimeError('Cannot select exactly one Nosana runtime; use --wrapper or --native')
    return choices[0]


def ip_candidate(value):
    try:
        if '%' in value:
            return None
        address = ipaddress.ip_address(value)
        effective = getattr(address, 'ipv4_mapped', None) or address
        if effective.is_loopback or effective.is_unspecified or effective.is_multicast:
            return None
        return str(address)
    except (ValueError, TypeError):
        return None


def resolver_candidates(text):
    values = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == 'nameserver':
            value = ip_candidate(fields[1])
            if value and value not in values:
                values.append(value)
    return values[:3]


def bounded_command(args, timeout=20):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           text=True, timeout=timeout)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ''
        if isinstance(out, bytes):
            out = out.decode('utf-8', errors='replace')
        return 124, out


def finite_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0


def sanitize_probe_record(value):
    """Keep only expected measurement fields from our fixed-name probe."""
    if not isinstance(value, dict):
        return None
    kind = value.get('kind')
    allowed = {'identity', 'os_lookup', 'dns_A', 'dns_AAAA', 'pin_lookup',
               'https_normal', 'https_pinned', 'probe_deadline', 'probe_error'}
    if not isinstance(kind, str) or kind not in allowed:
        return None
    out = {'kind': kind}
    if value.get('mode') in ('normal', 'path'):
        out['mode'] = value['mode']
    stamp = parse_timestamp(value.get('utc'))
    if stamp:
        out['utc'] = stamp
    if kind == 'identity':
        for field in ('node', 'glibc'):
            item = value.get(field)
            if isinstance(item, str) and re.fullmatch(r'v?\d+(?:\.\d+){1,3}', item):
                out[field] = item
        resolvers = value.get('resolver', [])
        if not isinstance(resolvers, list):
            return None
        out['resolver'] = [item for item in resolvers
                           if isinstance(item, str) and ip_candidate(item)]
        return out
    if isinstance(value.get('name'), str) and value['name'] in FIXED_NAMES:
        out['name'] = value['name']
    if isinstance(value.get('server'), str) and ip_candidate(value['server']):
        out['server'] = value['server']
    if isinstance(value.get('ok'), bool):
        out['ok'] = value['ok']
    if finite_number(value.get('ms')):
        out['ms'] = value['ms']
    if 'code' in value:
        out['code'] = value['code'] if isinstance(value['code'], str) and value['code'] in ERROR_CODES else 'UNKNOWN_ERROR'
    result = value.get('value')
    if isinstance(result, dict) and kind.startswith('https_'):
        answer = {}
        status = result.get('status')
        if isinstance(status, int) and 100 <= status <= 599:
            answer['status'] = status
        for field in ('remote', 'pinned'):
            if isinstance(result.get(field), str) and ip_candidate(result[field]):
                answer[field] = result[field]
        for field in ('dnsMs', 'tcpMs', 'tlsMs'):
            if finite_number(result.get(field)):
                answer[field] = result[field]
        out['value'] = answer
    return out


def expected_empty(result):
    return result.get('kind') == 'dns_AAAA' and result.get('code') == 'ENODATA'


class Runtime:
    def __init__(self, mode, selected):
        self.mode = mode
        self.selected = selected
        self.client = (NATIVE_COMMAND[:] if mode == 'native' else
                       ['docker', 'exec', selected['wrapperId'], 'podman'])
        self.candidates = []
        self.readiness_info = {}
        self.log_identities = {}

    def overlay_arguments(self):
        forbidden = (() if self.mode == 'native' else
                     (namespace_id(self.selected['wrapperPid']),))
        return {'pid': self.selected['pid'], 'expected_start': self.selected['start'],
                'forbidden_namespaces': forbidden}

    def check_identity(self):
        s = self.selected
        if process_start(s['pid']) != s['start']:
            raise RuntimeError('Original node process changed')
        if self.mode == 'native':
            if native_identity() != s['nativeIdentity']:
                raise RuntimeError('Native service changed')
            current = command(self.client + ['inspect', 'nosana-node', '--format',
                                             '{{.Id}}|{{.State.Status}}|{{.State.Pid}}'])
            if current != s['nodeId'] + '|running|' + str(s['pid']):
                raise RuntimeError('Native node identity changed')
        else:
            outer = command(['docker', 'inspect', s['wrapper'], '--format', '{{.Id}}|{{.State.Running}}'])
            current = command(self.client + ['inspect', 'nosana-node', '--format', '{{.Id}}|{{.State.Status}}'])
            if outer != s['wrapperId'] + '|true' or current != s['nodeId'] + '|running':
                raise RuntimeError('Wrapper or node identity changed')

    def readiness(self):
        self.check_identity()
        target_network = os.stat('/proc/%d/ns/net' % self.selected['pid'])
        forbidden_pids = [os.getpid()]
        if self.mode == 'classic':
            forbidden_pids.append(self.selected['wrapperPid'])
        for pid in forbidden_pids:
            other_network = os.stat('/proc/%d/ns/net' % pid)
            if (target_network.st_dev, target_network.st_ino) == (other_network.st_dev, other_network.st_ino):
                raise RuntimeError('Host-networked node containers are unsupported')
        if command(self.client + ['info', '--format', '{{.Host.Security.Rootless}}']) != 'false':
            raise RuntimeError('Rootless Podman is unsupported')
        expression = "JSON.stringify({node:process.version,glibc:process.report.getReport().header.glibcVersionRuntime||null,resolver:[...require('node:fs').readFileSync('/etc/resolv.conf','utf8').matchAll(/^nameserver\\s+(\\S+)/gm)].map(x=>x[1])})"
        value = json.loads(command(self.client + ['exec', self.selected['nodeId'], 'node', '-p', expression]))
        if not value.get('glibc') or not value.get('resolver'):
            raise RuntimeError('A glibc-based node with configured DNS is required')
        identity = sanitize_probe_record({'kind': 'identity', **value})
        if not identity or not identity.get('node') or not identity.get('glibc'):
            raise RuntimeError('Unrecognized node runtime')
        if self.mode == 'native':
            candidate_path = pathlib.Path('/run/systemd/resolve/resolv.conf')
            text = candidate_path.read_text() if candidate_path.exists() else pathlib.Path('/etc/resolv.conf').read_text()
            origin = 'host upstream resolver file'
        else:
            text = command(['docker', 'exec', self.selected['wrapperId'], 'cat', '/etc/resolv.conf'])
            origin = 'wrapper resolver file'
        self.candidates = resolver_candidates(text)
        self.readiness_info = {'runtime': self.mode, 'nodeVersion': identity['node'],
                               'glibc': identity['glibc'], 'containerResolvers': identity['resolver'],
                               'directResolverCandidates': self.candidates, 'candidateSource': origin,
                               'candidateNote': 'Candidates are not proof of effective forwarding overrides.'}
        # Constructing and releasing handles checks target separation without mounting.
        trial = NamespaceOverlay(**self.overlay_arguments())
        trial._release()
        return self.readiness_info

    def probe_round(self):
        def one(mode):
            deadline = int(time.time() * 1000) + PROBE_LIMITS['processMs']
            args = self.client + ['exec', self.selected['nodeId'], 'node', '-e', NODE_PROBE,
                                  mode, json.dumps(self.candidates), json.dumps(PROBE_LIMITS), str(deadline)]
            rc, out = bounded_command(args, PROBE_LIMITS['outerSeconds'])
            records = []
            for line in out.splitlines():
                try:
                    item = sanitize_probe_record(json.loads(line))
                except (ValueError, TypeError, KeyError):
                    item = None
                if item is None:
                    records.append({'kind': 'invalid_probe_output', 'ok': False})
                else:
                    records.append(item)
            if rc:
                records.append({'kind': 'command_error', 'mode': mode, 'ok': False, 'returnCode': rc})
            return records
        # No pool survives this call: overlay.start() later forks with no probe threads.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(one, mode) for mode in ('normal', 'path')]
            return [record for future in futures for record in future.result()]

    def log_sources(self):
        sources = []
        self.log_identities = {}
        sources.append(('node', self._log_path(self.selected['nodeId'], 'node')))
        rows = command(self.client + ['ps', '--format', '{{.ID}}|{{.Names}}']).splitlines()
        matches = []
        for row in rows:
            fields = row.split('|', 1)
            if len(fields) == 2 and fields[1].startswith('frpc-api-'):
                matches.append(fields[0])
        # An ambiguous/missing API proxy log is reported as unavailable, not guessed.
        sources.append(('api_frpc', self._log_path(matches[0], 'api_frpc') if len(matches) == 1 else None))
        return sources

    def check_log_sources(self):
        if not self.log_identities:
            return []
        try:
            identifiers = [item['id'] for item in self.log_identities.values()]
            lines = command(self.client + ['inspect', *identifiers, '--format',
                            '{{.Id}}|{{.State.Status}}|{{.State.StartedAt}}|{{json .HostConfig.LogConfig}}']).splitlines()
            current = {}
            for line in lines:
                identity, status, started, config = line.split('|', 3)
                current[identity] = (status, started, json.loads(config).get('Path'))
            return [{'source': source, 'category': 'container_changed'}
                    for source, item in self.log_identities.items()
                    if current.get(item['id']) != ('running', item['started'], item['path'])]
        except (OSError, RuntimeError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
            return [{'source': source, 'category': 'identity_unavailable'} for source in self.log_identities]

    def _log_path(self, container_id, source):
        try:
            identity, status, started, config = command(self.client + ['inspect', container_id, '--format',
                '{{.Id}}|{{.State.Status}}|{{.State.StartedAt}}|{{json .HostConfig.LogConfig}}']).split('|', 3)
            cfg = json.loads(config)
            if not re.fullmatch(r'[0-9a-f]{64}', identity) or status != 'running':
                return None
            base = ('/var/lib/containers/storage/overlay-containers/' if self.mode == 'classic'
                    else '/var/lib/nosana/containers/overlay-containers/')
            expected = base + identity + '/userdata/ctr.log'
            if cfg.get('Type') != 'k8s-file' or cfg.get('Path') != expected:
                return None
            self.log_identities[source] = {'id': identity, 'started': started, 'path': expected}
            if self.mode == 'classic':
                return pathlib.Path('/proc', str(self.selected['wrapperPid']), 'root' + expected)
            return pathlib.Path(expected)
        except (OSError, RuntimeError, ValueError, TypeError, AttributeError, subprocess.TimeoutExpired):
            return None


def discover_runtime(wrapper=None, native=False):
    if wrapper is not None:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', wrapper):
            raise RuntimeError('Invalid wrapper name')
        return Runtime('classic', discover(wrapper))
    if native:
        return Runtime('native', discover_native())
    wrappers = []
    known = {}
    if shutil.which('docker'):
        rc, out = bounded_command(['docker', 'ps', '--format', '{{.Names}}|{{.Image}}'], 8)
        if rc == 0:
            for row in out.splitlines():
                fields = row.split('|', 1)
                if len(fields) == 2 and fields[1].startswith(('nosana/podman:', 'nosana/podman@')):
                    try:
                        known[fields[0]] = discover(fields[0])
                        wrappers.append(fields[0])
                    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
                        continue
    selected_native = None
    if pathlib.Path(NATIVE_CLIENT).exists() and pathlib.Path(NATIVE_SOCKET).exists():
        try:
            selected_native = discover_native()
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
            pass
    mode, selected_wrapper = choose_layout(wrappers, selected_native is not None)
    return Runtime(mode, selected_native if mode == 'native' else known[selected_wrapper])


def summarize_probes(records):
    groups = {}
    for item in records:
        kind = item.get('kind', 'unknown')
        if kind == 'identity':
            continue
        name = item.get('name', '')
        server = item.get('server', '')
        key = '|'.join((kind, name, server))
        group = groups.setdefault(key, {'samples': 0, 'errors': 0, 'emptyAnswers': 0, 'times': [], 'httpStatuses': {}})
        group['samples'] += 1
        group['errors'] += int(item.get('ok') is False and not expected_empty(item))
        group['emptyAnswers'] += int(expected_empty(item))
        if finite_number(item.get('ms')):
            group['times'].append(item['ms'])
        status = item.get('value', {}).get('status')
        if status is not None:
            group['httpStatuses'][str(status)] = group['httpStatuses'].get(str(status), 0) + 1
    for group in groups.values():
        values = sorted(group.pop('times'))
        group['maxMs'] = values[-1] if values else None
        group['medianMs'] = values[len(values) // 2] if values else None
        group['atLeast1s'] = sum(x >= 1000 for x in values)
    return groups


def run_assessment(runtime, durations, interval=10, stop=None, overlay_factory=NamespaceOverlay,
                   clock=time.monotonic, sleep=time.sleep, emit=None):
    """Run bounded phases; return only after attempted restoration, even on error."""
    stop = stop or (lambda: False)
    emit = emit or (lambda _value: None)
    result = {'version': VERSION, 'startedUtc': utc_now(), 'phases': {},
              'restoration': {'event': 'not_applied', 'changes': 'none'},
              'interrupted': False, 'error': None, 'runtime': getattr(runtime, 'mode', 'unknown'),
              'configuration': getattr(runtime, 'readiness_info', {})}
    overlay = None
    cursors = {}
    initial_issues = []
    try:
        for source, path in runtime.log_sources():
            if path is None:
                initial_issues.append({'source': source, 'category': 'unavailable'})
            else:
                cursor = LogCursor(path, source)
                initial_issues.extend(cursor.prime())
                cursors[source] = cursor
    except Exception:
        initial_issues = [{'source': source, 'category': 'unavailable'} for source in ('node', 'api_frpc')]

    def phase(name, seconds):
        entry = {'seconds': 0.0, 'rounds': 0, 'startedUtc': utc_now(), 'endedUtc': None,
                 'log_events': [], 'log_issues': list(initial_issues), 'probe_summary': {}}
        result['phases'][name] = entry
        start = clock()
        records = []
        emit({'event': 'phase_start', 'phase': name, 'utc': entry['startedUtc'], 'plannedSeconds': seconds})

        def collect():
            check_sources = getattr(runtime, 'check_log_sources', None)
            if check_sources:
                identity_issues = check_sources()
                entry['log_issues'].extend(identity_issues)
                for issue in identity_issues:
                    emit({'event': 'log_coverage', 'phase': name, **issue})
            for source, cursor in cursors.items():
                events, issues = cursor.poll()
                for item in events:
                    # Keep timestamps in the standalone report; count observation phase,
                    # with outside-phase events marked rather than silently reassigned.
                    if item['utc'] < entry['startedUtc']:
                        issues.append({'source': source, 'category': 'outside_phase_timestamp'})
                    entry['log_events'].append(item)
                    emit({'event': 'daemon_record', 'phase': name, **item})
                entry['log_issues'].extend(issues)
                for issue in issues:
                    emit({'event': 'log_coverage', 'phase': name, **issue})

        try:
            while not stop() and clock() - start < seconds:
                runtime.check_identity()
                collect()
                round_start = clock()
                measured = runtime.probe_round()
                records.extend(measured)
                entry['rounds'] += 1
                emit({'event': 'probe_round', 'phase': name, 'utc': utc_now(),
                      'round': entry['rounds'], 'results': measured})
                collect()
                until = min(start + seconds, round_start + interval)
                while not stop() and clock() < until:
                    sleep(min(0.2, max(0, until - clock())))
            collect()
        finally:
            entry['seconds'] = max(0.0, clock() - start)
            entry['endedUtc'] = utc_now()
            entry['probe_summary'] = summarize_probes(records)
            # Rates are unavailable whenever source coverage was interrupted/unknown.
            entry['daemon_summary'] = {}
            for source in ('node', 'api_frpc'):
                matching = [e for e in entry['log_events'] if e['source'] == source]
                errors = sum(e['kind'] == 'error' for e in matching)
                issue_categories = sorted({i['category'] for i in entry['log_issues'] if i['source'] == source})
                complete = source in cursors and not issue_categories
                entry['daemon_summary'][source] = {
                    'matchingErrorRecords': errors,
                    'transitionMarkers': sum(e['kind'] == 'transition' for e in matching),
                    'coverageComplete': complete, 'coverageIssues': issue_categories,
                    'errorRecordsPerMinute': (errors * 60 / entry['seconds']) if complete and entry['seconds'] > 0 else None}
            emit({'event': 'phase_finish', 'phase': name, 'seconds': entry['seconds'],
                  'rounds': entry['rounds'], 'daemonSummary': entry['daemon_summary']})

    try:
        if durations.get('baseline', 0) > 0:
            phase('baseline', durations['baseline'])
        if not stop():
            runtime.check_identity()
            overlay = overlay_factory(**runtime.overlay_arguments())
            active = overlay.start()
            emit({**active, 'event': 'mitigation_active', 'utc': utc_now()})
            phase('trial', durations['trial'])
    except KeyboardInterrupt:
        result['interrupted'] = True
    except Exception as exc:
        result['error'] = type(exc).__name__
    finally:
        if overlay is not None:
            try:
                result['restoration'] = overlay.close()
            except BaseException as exc:
                result['restoration'] = {'event': 'cleanup_unconfirmed', 'errorType': type(exc).__name__}
            # Never enter recovery or claim success unless the owned mount was removed.
            if (result['restoration'].get('event') != 'restored' or
                    not result['restoration'].get('restorationVerified')):
                result['error'] = 'RestorationUnverified'
            try:
                emit({'event': 'mitigation_finish', 'utc': utc_now(), 'restoration': result['restoration']})
            except Exception:
                result['error'] = result['error'] or 'EvidenceWriteError'
    result['interrupted'] = result['interrupted'] or bool(stop())
    if not result['error'] and not result['interrupted'] and durations.get('recovery', 0) > 0:
        try:
            phase('recovery', durations['recovery'])
        except KeyboardInterrupt:
            result['interrupted'] = True
        except Exception as exc:
            result['error'] = type(exc).__name__
    result['interrupted'] = result['interrupted'] or bool(stop())
    result['finishedUtc'] = utc_now()
    result['exitCode'] = 1 if result['error'] else (130 if result['interrupted'] else 0)
    return result


def render_report(result):
    lines = ['Nosana DNS Assist %s — experimental comparison' % VERSION,
             'Started UTC: ' + result['startedUtc'], 'Finished UTC: ' + result['finishedUtc'],
             'Runtime: ' + result['runtime'], 'Outcome: ' + ('interrupted' if result['interrupted'] else ('error' if result['error'] else 'completed')),
             'Restoration: ' + json.dumps(result['restoration'], sort_keys=True),
             'Failure classification: ' + str(result['error'] or 'none'), '',
             'This report does not establish a fix. Existing daemon workers may retain old settings.',
             'The trial changes DNS retry timing only; DNS servers, host DNS, FRPC, CPU/QoS and jobs are unchanged.',
             'HTTP 404 at the manager root demonstrates HTTPS reachability, not authenticated service health.',
             'Probe results are fresh clients. Daemon counts below are matching log records, not unique incidents.',
             'Rates use actual phase elapsed time and are N/A when log coverage is incomplete.',
             'Log phase attribution is collection time; older timestamps make the affected rate unavailable.', '',
             'Runtime configuration: ' + json.dumps(result.get('configuration', {}), sort_keys=True), '']
    transitions = 0
    for name, phase in result['phases'].items():
        lines.extend([name.upper(), 'UTC: %s to %s' % (phase['startedUtc'], phase['endedUtc']),
                      'Elapsed %.3f seconds; %d probe rounds' % (phase['seconds'], phase['rounds'])])
        for source, stats in phase['daemon_summary'].items():
            rate = stats['errorRecordsPerMinute']
            lines.append('%s: %d matching error records; %s records/min; %d transition markers; coverage %s' % (
                source, stats['matchingErrorRecords'], 'N/A' if rate is None else '%.3f' % rate,
                stats['transitionMarkers'], 'complete' if stats['coverageComplete'] else 'incomplete'))
            if stats['coverageIssues']:
                lines.append('  Coverage issues: ' + ', '.join(stats['coverageIssues']))
            transitions += stats['transitionMarkers']
        lines.append('Probe summaries (separate from daemon evidence):')
        for key, stats in phase['probe_summary'].items():
            maximum = stats['maxMs']
            lines.append('  %s: n=%d errors=%d empty-AAAA=%d max-ms=%s >=1s=%d HTTP=%s' % (
                key, stats['samples'], stats['errors'], stats['emptyAnswers'],
                'N/A' if maximum is None else '%.3f' % maximum, stats['atLeast1s'],
                json.dumps(stats['httpStatuses'], sort_keys=True)))
        lines.append('Sanitized actual-daemon event timeline:')
        if not phase['log_events']:
            lines.append('  No allowlisted matching records observed. This is not proof of no unlogged failures.')
        for event in phase['log_events']:
            lines.append('  %(utc)s %(source)s %(kind)s %(category)s' % event)
        lines.append('')
    if transitions == 0:
        lines.append('No recognized job-transition markers were observed; post-job behavior was not demonstrated.')
    lines.extend(['', 'Only allowlisted event categories/timestamps are retained; no raw logs, environments or wallet data are retained.',
                  'Interpret with the operator symptom and comparable job transitions. Healthy probes alone do not prove improvement.'])
    return '\n'.join(lines) + '\n'


def write_report(directory, result):
    path = pathlib.Path(directory) / 'REPORT.txt'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        stream.write(render_report(result))
    return path


def give_reports_to_invoker(directory):
    uid, gid = os.environ.get('SUDO_UID'), os.environ.get('SUDO_GID')
    if not (uid and gid and uid.isdecimal() and gid.isdecimal()):
        return
    uid, gid = int(uid), int(gid)
    for name in ('REPORT.txt', 'evidence.jsonl'):
        path = pathlib.Path(directory) / name
        if path.exists():
            os.chown(path, uid, gid, follow_symlinks=False)
    os.chown(directory, uid, gid, follow_symlinks=False)


def run_continuous(runtime, stop=None, overlay_factory=NamespaceOverlay,
                   sleep=time.sleep, notify=None, emit=None):
    """Apply immediately; retain only lifecycle state, then verify restoration."""
    stop = stop or (lambda: False)
    emit = emit or (lambda _value: None)
    result = {'restoration': {'event': 'not_applied', 'changes': 'none'},
              'error': None, 'interrupted': False, 'exitCode': 0}
    overlay = None
    try:
        if not stop():
            runtime.check_identity()
            overlay = overlay_factory(**runtime.overlay_arguments())
            active = overlay.start()
            runtime.check_identity()
            overlay.check_active(active)
            if not stop():
                if notify:
                    notify()
                emit({**active, 'event': 'assist_active'})
            while not stop():
                runtime.check_identity()
                overlay.check_active(active)
                # A worker that has already restored must not leave an "active"
                # service behind. Its terminal reply remains queued for close().
                channel = getattr(overlay, 'channel', None)
                if channel is not None and select.select([channel], [], [], 0)[0]:
                    raise RuntimeError('Namespace worker stopped')
                for _ in range(25):
                    if stop():
                        break
                    sleep(0.2)
    except KeyboardInterrupt:
        result['interrupted'] = True
    except Exception as exc:
        result['error'] = type(exc).__name__
    finally:
        if overlay is not None:
            try:
                result['restoration'] = overlay.close()
            except BaseException as exc:
                result['restoration'] = {'event': 'cleanup_unconfirmed', 'errorType': type(exc).__name__}
            if (result['restoration'].get('event') != 'restored' or
                    not result['restoration'].get('restorationVerified')):
                result['error'] = 'RestorationUnverified'
        try:
            emit({'event': 'assist_stopped', 'restoration': result['restoration'],
                  'error': result['error']})
        except Exception:
            result['error'] = result['error'] or 'OutputError'
    result['interrupted'] = result['interrupted'] or bool(stop())
    result['exitCode'] = 1 if result['error'] else 0
    return result


def notify_ready(address):
    if not address or address[0] not in ('/', '@'):
        raise RuntimeError('The service notification socket is unavailable')
    if address.startswith('@'):
        address = '\0' + address[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel:
        channel.settimeout(5)
        channel.connect(address)
        channel.sendall(b'READY=1\nSTATUS=DNS retry assist active; temporary container overlay')


def service_source():
    # The checksum-verifying GitHub launcher keeps its exact source in b.
    # Direct-file execution uses that file instead, without another network fetch.
    source = globals().get('b')
    if not isinstance(source, bytes):
        filename = globals().get('__file__')
        if not filename:
            raise RuntimeError('Source bytes are unavailable; use the documented launcher or --foreground')
        source = pathlib.Path(filename).read_bytes()
    if not source or len(source) > 2000000:
        raise RuntimeError('Unsupported application source size')
    return source


def service_command(source_bytes, child_args):
    if not isinstance(source_bytes, bytes) or not source_bytes or len(source_bytes) > 2000000:
        raise RuntimeError('Unsupported application source')
    payload = base64.b64encode(zlib.compress(source_bytes, 9)).decode('ascii')
    if len(payload) > 100000:
        raise RuntimeError('Compressed application source is too large for service transport')
    interpreter = str(pathlib.Path(sys.executable).resolve())
    # Source is data, not ExecStart text. Fixed bootstrap and validated selectors
    # contain no systemd expansion characters, including on older systemd releases.
    if any(character in interpreter for character in ('$', '%')):
        raise RuntimeError('Unsupported Python executable path')
    properties = ['Type=notify', 'NotifyAccess=main', 'TimeoutStartSec=90',
                  'TimeoutStopSec=120', 'KillMode=control-group', 'Restart=no',
                  'UMask=0077', 'StandardInput=data', 'StandardInputData=' + payload,
                  'StandardOutput=journal', 'StandardError=journal']
    return (['systemd-run', '--quiet', '--collect', '--unit=' + SERVICE_UNIT,
             '--description=Temporary Nosana DNS Assist'] +
            ['--property=' + value for value in properties] +
            ['--', interpreter, '-I', '-c', SERVICE_BOOTSTRAP, '--service-child', *child_args])


def service_state():
    output = command(['systemctl', 'show', SERVICE_UNIT, '--no-pager',
                      '--property=LoadState,ActiveState,SubState'])
    state = dict(line.split('=', 1) for line in output.splitlines() if '=' in line)
    if state.get('LoadState') not in ('not-found', 'loaded', 'masked', 'error', 'bad-setting', 'merged'):
        raise RuntimeError('Unable to identify the service state')
    return state


def launch_service(source_bytes, args):
    status_command = 'sudo systemctl status nosana-dns-assist --no-pager'
    stop_command = 'sudo systemctl stop nosana-dns-assist'
    state = service_state()
    if state['LoadState'] != 'not-found':
        print('A nosana-dns-assist unit already exists; no second service was started.', flush=True)
        print('Status: ' + status_command, flush=True)
        print('Stop: ' + stop_command, flush=True)
        return 1
    child_args = []
    if args.wrapper:
        child_args.extend(['--wrapper', args.wrapper])
    if args.native:
        child_args.append('--native')
    if args.expect_host:
        child_args.extend(['--expect-host', args.expect_host])
    try:
        started = subprocess.run(service_command(source_bytes, child_args),
                                 capture_output=True, text=True, timeout=220)
    except KeyboardInterrupt:
        print('Startup wait interrupted; the service may still be starting.', flush=True)
        print('Status: ' + status_command, flush=True)
        print('Stop: ' + stop_command, flush=True)
        return 130
    except subprocess.TimeoutExpired:
        print('Service startup was not confirmed before the deadline. Check its current status.', flush=True)
        print('Status: ' + status_command, flush=True)
        return 1
    if started.returncode != 0:
        print('Assist startup was not confirmed; no existing service was replaced.', flush=True)
        print('Status: ' + status_command, flush=True)
        print('Details: sudo journalctl -u nosana-dns-assist -n 20 --no-pager', flush=True)
        return 1
    state = service_state()
    if state.get('ActiveState') != 'active' or state.get('SubState') != 'running':
        print('Assist is no longer active. Check its current status.', flush=True)
        print('Status: ' + status_command, flush=True)
        return 1
    print('Assist active; SSH can close. It remains active until stopped, rebooted, or the target changes.', flush=True)
    print('Status: ' + status_command, flush=True)
    print('Stop: ' + stop_command, flush=True)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version='Nosana DNS Assist ' + VERSION)
    layout = parser.add_mutually_exclusive_group()
    layout.add_argument('--wrapper', help='Explicit Docker wrapper; otherwise select one valid layout automatically')
    layout.add_argument('--native', action='store_true', help='Use the standard managed native Podman service')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='Read-only runtime, resolver and probe check; no overlay or report files')
    mode.add_argument('--diagnose', action='store_true', help='Opt-in baseline/trial/recovery diagnostics with a local report')
    mode.add_argument('--foreground', action='store_true', help='Apply continuously in this terminal; Ctrl-C restores and quits')
    mode.add_argument('--service-child', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--expect-host', help='Abort if the short host name differs')
    parser.add_argument('--baseline-seconds', type=float, default=300)
    parser.add_argument('--trial-seconds', type=float, default=900)
    parser.add_argument('--recovery-seconds', type=float, default=60)
    parser.add_argument('--interval', type=float, default=10)
    args = parser.parse_args(argv)
    durations = {'baseline': args.baseline_seconds, 'trial': args.trial_seconds, 'recovery': args.recovery_seconds}
    if any(not math.isfinite(x) or x < 0 or x > 86400 for x in durations.values()) or args.trial_seconds == 0:
        parser.error('Durations must be finite, nonnegative and at most 86400 seconds; trial must be positive')
    if not math.isfinite(args.interval) or args.interval < 5 or args.interval > 3600:
        parser.error('Interval must be between 5 and 3600 seconds')
    if not args.diagnose and (durations != {'baseline': 300, 'trial': 900, 'recovery': 60} or args.interval != 10):
        parser.error('Comparison durations and probe interval require --diagnose')
    if args.wrapper is not None and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', args.wrapper):
        parser.error('Invalid wrapper name')
    if args.expect_host is not None and not re.fullmatch(r'[A-Za-z0-9_.-]+', args.expect_host):
        parser.error('Invalid expected host name')
    if args.expect_host and socket.gethostname().split('.')[0] != args.expect_host:
        parser.error('Host identity mismatch')
    if os.geteuid() != 0:
        parser.error('Run with sudo/root; help and version do not require root')
    if not (args.check or args.diagnose or args.foreground or args.service_child):
        return launch_service(service_source(), args)
    notify_address = None
    if args.service_child:
        # Only this service's main process may notify readiness. Podman also
        # understands NOTIFY_SOCKET, so do not pass it to runtime subprocesses.
        notify_address = os.environ.pop('NOTIFY_SOCKET', None)
        if not notify_address:
            parser.error('The internal service mode requires a systemd notification socket')
    stop = [False]
    def stopping(*_):
        stop[0] = True
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stopping)
    runtime = discover_runtime(args.wrapper, args.native)
    info = runtime.readiness()
    print('Nosana DNS Assist %s — %s layout' % (VERSION, runtime.mode), flush=True)
    if args.check:
        measured = runtime.probe_round()
        print(json.dumps({'check': 'read_only', 'configuration': info,
                          'probes': summarize_probes(measured), 'changes': 'none'}, sort_keys=True), flush=True)
        fatal = any(item.get('kind') in ('command_error', 'invalid_probe_output', 'probe_error') for item in measured)
        print('Check complete. No settings changed and no report files created.', flush=True)
        return 1 if fatal else 0
    if not args.diagnose:
        def lifecycle(value):
            if value['event'] == 'assist_active':
                print('DNS retry assist active. Original DNS servers retained; no probes or log collection.', flush=True)
                if args.foreground:
                    print('Keep this terminal open; Ctrl-C restores and quits.', flush=True)
            elif value['event'] == 'assist_stopped':
                print('Restoration: ' + json.dumps(value['restoration'], sort_keys=True), flush=True)
                if value['error']:
                    print('Assist stopped: ' + value['error'], flush=True)
        return run_continuous(runtime, stop=lambda: stop[0],
                              notify=(lambda: notify_ready(notify_address)) if args.service_child else None,
                              emit=lifecycle)['exitCode']
    print('Opt-in DNS retry comparison; no service restart or DNS-server replacement.', flush=True)
    directory = tempfile.mkdtemp(prefix='nosana-dns-assist-', dir='/tmp')
    evidence = pathlib.Path(directory) / 'evidence.jsonl'
    fd = os.open(evidence, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    print('Planned phases: baseline %.0fs, trial %.0fs, recovery %.0fs; collection overhead can add time.' % tuple(durations.values()), flush=True)
    print('Ctrl-C ends collection and restores the original settings. Report directory: ' + directory, flush=True)
    with os.fdopen(fd, 'w') as stream:
        def emit(value):
            stream.write(json.dumps(value, separators=(',', ':')) + '\n')
            stream.flush()
            if value.get('event') == 'phase_start':
                print('Starting ' + value['phase'] + ' phase.', flush=True)
            elif value.get('event') == 'probe_round':
                measured = value['results']
                errors = sum(r.get('ok') is False and not expected_empty(r) for r in measured)
                slow = sum(r.get('ms', 0) >= 1000 for r in measured)
                if errors or slow or value['round'] % 6 == 0:
                    print('%s round %d: %d probe errors; %d measurements >=1 second' %
                          (value['phase'], value['round'], errors, slow), flush=True)
            elif value.get('event') == 'mitigation_finish':
                print('Restoration result: ' + value['restoration'].get('event', 'unknown'), flush=True)
        emit({'event': 'start', 'version': VERSION, 'utc': utc_now(), 'configuration': info,
              'plannedSeconds': durations, 'probeLimits': PROBE_LIMITS})
        result = run_assessment(runtime, durations, args.interval, stop=lambda: stop[0], emit=emit)
        try:
            emit({'event': 'finish', 'utc': utc_now(), 'exitCode': result['exitCode'],
                  'restoration': result['restoration'], 'error': result['error'], 'interrupted': result['interrupted']})
        except OSError:
            result['error'] = result['error'] or 'EvidenceWriteError'
            result['exitCode'] = 1
    report = write_report(directory, result)
    give_reports_to_invoker(directory)
    print('Send this one report: ' + str(report), flush=True)
    print('Optional structured supporting evidence: ' + str(evidence), flush=True)
    return result['exitCode']


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Exception as exc:
        # Avoid copying arbitrary runtime stderr or container payloads to reports.
        print('Unable to complete: %s. Check the selected runtime and permissions; no proven repair is implied.' % type(exc).__name__, file=sys.stderr)
        sys.exit(1)
