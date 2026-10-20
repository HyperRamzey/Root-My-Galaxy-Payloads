import sys, subprocess
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))
import generate_target as g

k = Path('/mnt/c/Users/admin/AppData/Local/Temp/opencode/hzij/kernel')
btf = Path('/tmp/hzij.btf')
b, e = g.extract_btf(k.read_bytes(), btf)
raw = subprocess.run(['bpftool', 'btf', 'dump', 'file', str(btf),
                      'format', 'raw'], capture_output=True, text=True,
                     check=True).stdout
s = g.parse_btf(raw)


def line(st, *members):
    print(st, 'size', hex(g.struct_size(raw, st)))
    d = s.get(st, {})
    for m in members:
        print('   ', m, hex(d[m]) if m in d else 'MISSING')


line('task_struct', 'tasks', 'pid', 'files', 'real_cred', 'cred', 'usage',
     'prio', 'normal_prio', 'task_group', 'pi_lock', 'pi_waiters',
     'pi_top_task', 'pi_blocked_on')
line('file', 'private_data', 'f_op')
line('pipe_inode_info', 'head', 'tail', 'max_usage', 'ring_size', 'bufs',
     'tmp_page')
line('pipe_buffer', 'page', 'offset', 'len', 'ops', 'flags', 'private')
line('kmem_cache', 'size', 'object_size', 'align', 'useroffset', 'usersize')
line('tty_struct', 'magic', 'ops', 'index', 'SAK_work', 'port')
line('tty_operations', 'lookup', 'open', 'write', 'ioctl', 'flush_buffer')
line('subprocess_info', 'work', 'complete', 'path', 'argv', 'envp', 'wait',
     'retval')
line('work_struct', 'data', 'entry', 'func')
line('selinux_state', 'enforcing')
line('mm_struct')
