#!/usr/bin/env python3
"""Lista os textos em português do código (fora dos testes), uma linha por
texto, já no formato das origens dos catálogos em crates/mb-core/i18n.

Uso: python3 tools/i18n_extract.py            -> imprime "arquivo<TAB>texto"
     python3 tools/i18n_extract.py --missing en  -> só o que falta em en.tsv
"""
import glob, re, sys

def literals(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith('//', i):
            i = src.find('\n', i); i = n if i < 0 else i
        elif src.startswith('/*', i):
            j = src.find('*/', i); i = n if j < 0 else j + 2
        elif c == 'r' and re.match(r'r#*"', src[i:]):
            h = re.match(r'r(#*)"', src[i:]).group(1)
            end = src.find('"' + h, i + 2 + len(h))
            out.append(src[i + 2 + len(h):end]); i = end + 1 + len(h)
        elif c == '"':
            j, buf = i + 1, []
            while j < n and src[j] != '"':
                if src[j] == '\\':
                    e = src[j + 1]
                    if e == 'n': buf.append('\n'); j += 2
                    elif e == 't': buf.append('\t'); j += 2
                    elif e == 'r': j += 2
                    elif e == '\n':
                        j += 2
                        while j < n and src[j] in ' \t\n': j += 1
                    elif e == 'u':
                        k = src.find('}', j); buf.append(chr(int(src[j + 3:k], 16))); j = k + 1
                    else: buf.append(e); j += 2
                else:
                    buf.append(src[j]); j += 1
            out.append(''.join(buf)); i = j + 1
        elif c == "'":
            m = re.match(r"'(\\.|[^\\'])'", src[i:])
            i += len(m.group(0)) if m else 1
        else:
            i += 1
    return out

def norm(s):
    s = s.replace('{{', '\x01').replace('}}', '\x02')
    s = re.sub(r'\{[^{}\n]*\}', '{}', s)
    return s.replace('\x01', '{').replace('\x02', '}')

HUMAN = re.compile(r'[A-Za-zÀ-ÿ]{2,}')
TECH = re.compile(r'^(--|[a-z0-9_.\-/:]+$|[A-Z_]{3,}$|SOFTWARE|SYSTEM|Software|HK|\\\\|%|https?:|\{\})')

def keep(t):
    if not HUMAN.search(t): return False
    if TECH.match(t) and ' ' not in t: return False
    if '\\' in t and ' ' not in t: return False
    return bool(re.search(r'[à-ÿÀ-Ý]', t) or ' ' in t or re.match(r'^[A-ZÁÉÍÓÚ][a-zà-ÿ]{2,}$', t))

def main():
    seen, rows = set(), []
    files = sorted(glob.glob('crates/*/src/*.rs'))
    for f in files:
        src = open(f, encoding='utf-8').read()
        cut = src.find('#[cfg(test)]\nmod tests')
        if cut > 0: src = src[:cut]
        for lit in literals(src):
            for line in norm(lit).split('\n'):
                t = line.strip()
                if t and t not in seen and keep(t):
                    seen.add(t); rows.append((f.split('/')[1] + '/' + f.split('/')[-1], t))
    if len(sys.argv) > 2 and sys.argv[1] == '--missing':
        have = set()
        for line in open(f'crates/mb-core/i18n/{sys.argv[2]}.tsv', encoding='utf-8'):
            if not line.startswith('#') and '\t' in line:
                have.add(line.split('\t')[0].replace('\\n', '\n').replace('\\t', '\t').replace('\\\\', '\\'))
        rows = [r for r in rows if r[1] not in have]
    for f, t in rows:
        print(f + '\t' + t.replace('\\', '\\\\').replace('\t', '\\t'))

main()
