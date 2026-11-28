"""Exercise actual Java binaries; server must run with --lab.session-ttl=PT5S.

python tools/lab7_smoke.py --url http://localhost:8080 --label docker
Requires JDK 21 and Python 3, standard library only.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import time
import urllib.request
import urllib.error

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--url', default='http://127.0.0.1:18087')
parser.add_argument('--label', default='local')
args = parser.parse_args()
java = shutil.which('java')
if not java and os.environ.get('JAVA_HOME'):
    java = str(Path(os.environ['JAVA_HOME']) / 'bin/java.exe')
if not java:
    raise SystemExit('JDK 21 is required (JAVA_HOME or PATH)')
evidence = root / 'report/lab7/evidence' / args.label
evidence.mkdir(parents=True, exist_ok=True)
jar = root / 'src/crypto-client/target/crypto-client-0.0.1-SNAPSHOT.jar'
for _ in range(60):
    try:
        with urllib.request.urlopen(args.url + '/v3/api-docs', timeout=2) as response:
            if response.status == 200:
                break
    except (OSError, urllib.error.URLError):
        time.sleep(1)
else:
    raise SystemExit('Server did not become ready')
result = subprocess.run([java, '-Dfile.encoding=UTF-8', '-cp', str(jar),
                         str(root / 'tools/Lab7Smoke.java'), args.url, str(evidence), '5'],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
(evidence / 'smoke.log').write_bytes(result.stdout)
if result.returncode:
    raise SystemExit(result.stdout.decode('utf-8', errors='replace'))
with (evidence / 'console.log').open('wb') as log:
    client = subprocess.Popen([java, '-Dfile.encoding=UTF-8', '-jar', str(jar), args.url],
                              stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)
    try:
        client.stdin.write('Перше повідомлення\n'.encode('utf-8'))
        client.stdin.flush()
        # Wait for the first reply, then let that session expire.
        for _ in range(100):
            if 'Session ID:' in (evidence / 'console.log').read_text(encoding='utf-8'):
                break
            time.sleep(0.1)
        else:
            raise RuntimeError('First client reply timed out')
        time.sleep(6)
        client.stdin.write('Повідомлення після завершення сесії 🔐\n/exit\n'.encode('utf-8'))
        client.stdin.flush()
        client.stdin.close()
        client.wait(timeout=20)
    finally:
        if client.poll() is None:
            client.kill()
text = (evidence / 'console.log').read_text(encoding='utf-8')
assert client.returncode == 0 and text.count('Session ID:') == 2, text
assert 'HTTP 440:' in text and 'Помилка' not in text, text
assert text.count('SHA-256 відповіді перевірено.') == 2, text
assert 'Original text: Повідомлення після завершення сесії 🔐' in text, text
print(result.stdout.decode('utf-8'))
print(text)
print('PASS: HTTP probes and packaged interactive console client')
