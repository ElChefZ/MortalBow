# Converte os YAML do LOLDrivers (Apache-2.0) numa lista compacta: sha256<TAB>categoria<TAB>nome
import sys, os, re, yaml
src, out = sys.argv[1], sys.argv[2]
rows = {}
hexre = re.compile(r'^[0-9a-f]{64}$')
for fn in sorted(os.listdir(src)):
    if not fn.endswith(('.yaml', '.yml')): continue
    try:
        d = yaml.safe_load(open(os.path.join(src, fn), encoding='utf-8'))
    except Exception as e:
        print('skip', fn, e, file=sys.stderr); continue
    if not isinstance(d, dict): continue
    cat = str(d.get('Category') or '').lower()
    cat = 'malicious' if 'malicious' in cat else 'vulnerable'
    tags = d.get('Tags') or []
    for s in d.get('KnownVulnerableSamples') or []:
        if not isinstance(s, dict): continue
        h = str(s.get('SHA256') or '').strip().lower()
        if not hexre.match(h): continue
        name = str(s.get('OriginalFilename') or s.get('Filename') or (tags[0] if tags else '') or '?')
        name = re.sub(r'[^A-Za-z0-9._ -]', '', name)[:60] or '?'
        rows.setdefault(h, (cat, name))
        ah = s.get('Authentihash') or {}
        a = str(ah.get('SHA256') or '').strip().lower() if isinstance(ah, dict) else ''
        if hexre.match(a): rows.setdefault('a:' + a, (cat, name))
with open(out, 'w', encoding='utf-8', newline='\n') as f:
    f.write('# MortalBow - base de drivers vulneraveis/maliciosos\n# Fonte: LOLDrivers (https://github.com/magicsword-io/LOLDrivers), Apache-2.0\n# Formato: sha256<TAB>categoria<TAB>nome   (prefixo a: = Authentihash SHA-256 do PE)\n')
    for h in sorted(rows):
        f.write(f'{h}\t{rows[h][0]}\t{rows[h][1]}\n')
print(len(rows), 'hashes')
