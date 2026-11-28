"""Run the packaged Java client against a real server; capture unmodified UTF-8 output."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import urllib.request
import urllib.error

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser()
parser.add_argument('--url', default='http://127.0.0.1:18080')
parser.add_argument('--start-server', action='store_true')
parser.add_argument('--label', default='local')
args = parser.parse_args()
evidence = root / 'report/lab7/evidence'
evidence.mkdir(parents=True, exist_ok=True)
java = shutil.which('java')
if not java:
    raise SystemExit('java is not on PATH')
server = None
log = None
try:
    if args.start_server:
        port = args.url.rsplit(':', 1)[1]
        log = (evidence / f'{args.label}-server.log').open('wb')
        server = subprocess.Popen([java, '-Dfile.encoding=UTF-8', '-jar', str(root / 'src/crypto-server/target/crypto-server-0.0.1-SNAPSHOT.jar'), f'--server.port={port}'], stdout=log, stderr=subprocess.STDOUT)
    for i in range(90):
        try:
            with urllib.request.urlopen(args.url + '/v3/api-docs', timeout=2) as r:
                spec_bytes = r.read()
            break
        except (OSError, urllib.error.URLError):
            if server and server.poll() is not None:
                raise RuntimeError('Server exited during startup')
            time.sleep(1)
    else:
        raise RuntimeError('Server did not become ready')
    spec = json.loads(spec_bytes)
    (evidence / f'{args.label}-openapi.json').write_bytes(spec_bytes)
    with urllib.request.urlopen(args.url + '/swagger-ui/index.html') as r:
        swagger_status = r.status
    with urllib.request.urlopen(urllib.request.Request(args.url + '/api/crypto-keys/generate/rsa-keys', data=b'', method='POST')) as r:
        generated_id = int(r.read())
    with urllib.request.urlopen(args.url + f'/api/crypto-keys/rsa-public-key/{generated_id}') as r:
        public_key = r.read()
        assert r.headers['x-rsa-id'] == str(generated_id)
    try:
        urllib.request.urlopen(args.url + '/api/crypto-keys/rsa-public-key/999999')
    except urllib.error.HTTPError as e:
        missing_status = e.code
        assert missing_status == 404
    else:
        raise AssertionError('Missing key unexpectedly returned success')
    inputs = 'Привіт, сервере!\nДруге повідомлення 🔐\n/exit\n'
    result = subprocess.run([java, '-Dfile.encoding=UTF-8', '-jar', str(root / 'src/crypto-client/target/crypto-client-0.0.1-SNAPSHOT.jar'), args.url], input=inputs.encode('utf-8'), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45)
    (evidence / f'{args.label}-client.log').write_bytes(result.stdout)
    output = result.stdout.decode('utf-8')
    assert result.returncode == 0
    assert output.count('Session ID:') == 2, output
    assert 'Original text: Привіт, сервере! | Received:' in output, output
    assert 'Original text: Друге повідомлення 🔐 | Received:' in output, output
    assert 'Помилка' not in output
    summary = dict(url=args.url, openapi=200, swagger=swagger_status, generated_id=generated_id,
                   public_key_bytes=len(public_key), missing_key=missing_status,
                   paths=list(spec['paths']), client_exchanges=2, result='PASS')
    (evidence / f'{args.label}-smoke.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=True, indent=2))
finally:
    if server:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
    if log:
        log.close()
