# auto_install.py — scan imports, install missing packages with safe pins
import ast, sys, importlib.util, subprocess, os

def get_imports(filepath):
    try:
        with open(filepath, encoding='utf-8', errors='ignore') as f:
            tree = ast.parse(f.read(), filename=filepath)
        imports = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.add(alias.name.split('.')[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module and node.level == 0:
                    imports.add(node.module.split('.')[0])
        return imports
    except Exception:
        return set()

bot_dir  = sys.argv[1]
libs_dir = sys.argv[2]
os.makedirs(libs_dir, exist_ok=True)

stdlib = getattr(sys, 'stdlib_module_names', set())

# import name → pip package (with pins where needed)
pip_map = {
    'cv2': 'opencv-python-headless',
    'PIL': 'Pillow',
    'sklearn': 'scikit-learn',
    'bs4': 'beautifulsoup4',
    'yaml': 'PyYAML',
    'dotenv': 'python-dotenv',
    'telegram': 'python-telegram-bot',
    'telebot': 'pyTelegramBotAPI',
    'aiogram': 'aiogram==3.13.1',
    'pyrogram': 'pyrogram',
    'telethon': 'Telethon',
    'aiohttp': 'aiohttp>=3.9.0,<3.11',
    'requests': 'requests',
    'httpx': 'httpx',
    'flask': 'Flask',
    'fastapi': 'fastapi',
    'uvicorn': 'uvicorn',
    'pymongo': 'pymongo',
    'motor': 'motor',
    'redis': 'redis',
    'sqlalchemy': 'SQLAlchemy',
    'pydantic': 'pydantic>=2.4.1,<2.10',
    'cryptography': 'cryptography',
    'nacl': 'PyNaCl',
    'Crypto': 'pycryptodome',
    'googletrans': 'googletrans==4.0.0rc1',
    'gtts': 'gTTS',
    'instaloader': 'instaloader',
    'yt_dlp': 'yt-dlp',
    'fake_useragent': 'fake-useragent',
    'lxml': 'lxml',
}

# Extra deps that must ride along with certain packages (fixes FailFast / typing clash)
BUNDLE = {
    'aiogram': [
        'aiogram==3.13.1',
        'aiohttp>=3.9.0,<3.11',
        'pydantic>=2.4.1,<2.10',
        'typing_extensions>=4.12.0',
        'magic-filter>=1.0.12',
        'certifi',
    ],
    'telegram': [
        'python-telegram-bot==21.6',
        'httpx>=0.27.0',
    ],
}

all_imports = set()
for root, dirs, files in os.walk(bot_dir):
    dirs[:] = [d for d in dirs if d not in ('libs', '__pycache__', '.git')]
    for fname in files:
        if fname.endswith('.py'):
            all_imports |= get_imports(os.path.join(root, fname))

# Prefer requirements.txt if present
req_file = os.path.join(bot_dir, 'requirements.txt')
if os.path.isfile(req_file):
    print('[auto_install] requirements.txt found → installing from it')
    r = subprocess.run(
        [sys.executable, '-m', 'pip', 'install', '-r', req_file, '-t', libs_dir,
         '--upgrade', '--no-cache-dir'],
        capture_output=True, text=True
    )
    if r.returncode == 0:
        print('[auto_install] ✓ requirements.txt')
    else:
        print(f'[auto_install] requirements warning: {(r.stderr or r.stdout)[:300]}')
    # still continue to fill gaps

to_install = []
seen_pkgs = set()
bundled = set()

for mod in sorted(all_imports):
    if not mod or mod.startswith('_') or mod in stdlib:
        continue
    # skip if already importable from system
    try:
        if importlib.util.find_spec(mod) is not None:
            # still force-bundle critical stacks into libs for isolation
            if mod not in BUNDLE:
                continue
    except Exception:
        pass

    if mod in BUNDLE and mod not in bundled:
        for pkg in BUNDLE[mod]:
            if pkg not in seen_pkgs:
                to_install.append(pkg)
                seen_pkgs.add(pkg)
        bundled.add(mod)
        continue

    pkg = pip_map.get(mod, mod)
    if pkg not in seen_pkgs:
        to_install.append(pkg)
        seen_pkgs.add(pkg)

if not to_install:
    print('[auto_install] all imports satisfied')
    sys.exit(0)

print(f'[auto_install] installing {len(to_install)} package(s)...')
# Install all in one go so dependency resolver works correctly
r = subprocess.run(
    [sys.executable, '-m', 'pip', 'install', *to_install, '-t', libs_dir,
     '--upgrade', '--no-cache-dir'],
    capture_output=True, text=True
)
if r.returncode == 0:
    for p in to_install:
        print(f'[auto_install] ✓ {p}')
else:
    err = (r.stderr or r.stdout or '')[:400]
    print(f'[auto_install] batch failed, trying one-by-one... {err}')
    for pkg in to_install:
        print(f'[auto_install] installing: {pkg}')
        r2 = subprocess.run(
            [sys.executable, '-m', 'pip', 'install', pkg, '-t', libs_dir,
             '--upgrade', '--no-cache-dir', '--quiet'],
            capture_output=True, text=True
        )
        if r2.returncode == 0:
            print(f'[auto_install] ✓ {pkg}')
        else:
            print(f'[auto_install] ✗ {pkg}: {(r2.stderr or "")[:150]}')

print('[auto_install] done')
