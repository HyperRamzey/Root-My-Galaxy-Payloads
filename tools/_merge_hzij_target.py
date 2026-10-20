"""Merge the freshly generated HZIJ offsets into the hand-tuned F946B target."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OLD = ROOT / 'src/targets/f946b-F946BXXS7GZE5/target.h'
NEW = ROOT / 'src/targets/f946b-F946BXXU7HZIJ/target.h'
NM = Path(r'C:\Users\admin\AppData\Local\Temp\opencode\hzij\vmlinux.nm')
BASE = 0xffffffc008000000

# Behavioral/hand-tuned macros: never take these from the generator.
BLOCK = {
    'BUILD_VARIANT_LABEL', 'BUILD_FINGERPRINT', 'P0_FINGERPRINT_HEADER',
    'SLIDE_FAKE_WAITER_PRIO', 'SLIDE_USE_FAKE_TASK',
}


def parse_defines(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r'#define\s+(\w+)\s+(\S.*)$', line)
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out


old = OLD.read_text(encoding='utf-8')
new = NEW.read_text(encoding='utf-8')
old_d = parse_defines(old)
new_d = parse_defines(new)

# Firmware-only symbol offsets the generator does not emit.
syms = {}
for line in NM.read_text(encoding='utf-8', errors='ignore').splitlines():
    p = line.split()
    if len(p) == 3:
        try:
            syms[p[2]] = int(p[0], 16)
        except ValueError:
            pass
want = {
    'ASHMEM_LLSEEK_OFF': 'ashmem_llseek',
    'CORE_PATTERN_OFF': 'core_pattern',
    'DELAYED_WORK_TIMER_FN_OFF': 'delayed_work_timer_fn',
    'DO_SAK_OFF': 'do_SAK',
    'DO_SAK_WORK_OFF': 'do_SAK_work',
    'MODPROBE_PATH_OFF': 'modprobe_path',
    'NFC_LLCP_SDREQ_TIMER_FN_OFF': 'nfc_llcp_sdreq_timer',
}
computed = {}
for macro, sym in want.items():
    if sym not in syms:
        raise SystemExit(f'missing symbol {sym}')
    computed[macro] = syms[sym] - BASE
# BL wait_for_common at 0xffffffc0080c909c; return site is caller + 4.
computed['SLIDE_TRACEFS_VFORK_CALLER_OFF'] = 0x0c90a0

replacements = {}
for k, v in new_d.items():
    if k in BLOCK or k not in old_d:
        continue
    if re.fullmatch(r'(0x[0-9a-fA-F]+|\d+)(ULL|UL|U)?', v):
        replacements[k] = v
replacements.update({k: f'0x{v:08x}ULL' for k, v in computed.items() if k in old_d})

for k in sorted(replacements):
    old_v = old_d[k]
    old = re.sub(r'(?m)^#define\s+' + re.escape(k) + r'\s+\S.*$',
                  f'#define {k} {replacements[k]}', old, count=1)
    print(f'{k:42s} {old_v[:22]:24s} -> {replacements[k]}')

# Identity.
old = old.replace('5.15.189-android13-8-33404244-abF946BXXS7GZE5',
                  '5.15.194-android13-8-34343818-abF946BXXU7HZIJ')
old = old.replace('F946BXXS7GZE5', 'F946BXXU7HZIJ')
old = old.replace('16/BP4A.251205.006/', '17/CP2A.260605.016/')
old = old.replace('2573036fbd2b', '455155dea193')
NEW.write_text(old, encoding='utf-8')
print('wrote', NEW)
