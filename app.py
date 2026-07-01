from flask import Flask, render_template, request, Response, jsonify, stream_with_context
import subprocess
import threading
import queue
import json
import os
import tempfile
import xml.etree.ElementTree as ET
import webbrowser
import time
import shutil

app = Flask(__name__)

scan_process = None
scan_queue = queue.Queue()
scan_lock = threading.Lock()

NMAP_PATHS = [
    'nmap',
    r'C:\Program Files (x86)\Nmap\nmap.exe',
    r'C:\Program Files\Nmap\nmap.exe',
    '/usr/bin/nmap',
    '/usr/local/bin/nmap',
    '/opt/homebrew/bin/nmap',
]

def find_nmap():
    for p in NMAP_PATHS:
        try:
            resolved = shutil.which(p) or (p if os.path.isfile(p) else None)
            if not resolved:
                continue
            r = subprocess.run([resolved, '--version'], capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                return resolved, r.stdout.split('\n')[0].strip()
        except Exception:
            continue
    return None, None


@app.route('/')
def index():
    nmap_bin, nmap_ver = find_nmap()
    return render_template('index.html', nmap_available=bool(nmap_bin), nmap_version=nmap_ver or '')


@app.route('/api/check-nmap')
def check_nmap():
    nmap_bin, nmap_ver = find_nmap()
    return jsonify({'available': bool(nmap_bin), 'version': nmap_ver or '', 'path': nmap_bin or ''})


@app.route('/api/scan', methods=['POST'])
def start_scan():
    global scan_process
    data = request.json or {}
    target = data.get('target', '').strip()
    args = data.get('args', [])

    if not target:
        return jsonify({'error': 'No target specified'}), 400

    nmap_bin, _ = find_nmap()
    if not nmap_bin:
        return jsonify({'error': 'nmap not found on this system'}), 500

    with scan_lock:
        if scan_process and scan_process.poll() is None:
            scan_process.kill()
            time.sleep(0.3)

        while not scan_queue.empty():
            try:
                scan_queue.get_nowait()
            except Exception:
                break

        tmp_xml = os.path.join(tempfile.gettempdir(), f'nmap_{int(time.time())}.xml')

        full_cmd = [nmap_bin] + list(args) + ['-oX', tmp_xml, '-v', '--', target]

        try:
            scan_process = subprocess.Popen(
                full_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                encoding='utf-8',
                errors='replace'
            )
        except Exception as e:
            return jsonify({'error': str(e)}), 500

        def read_output(proc, xml_path):
            try:
                for line in proc.stdout:
                    scan_queue.put({'type': 'output', 'data': line})
            except Exception:
                pass

            code = proc.wait()

            xml_content = ''
            try:
                if os.path.exists(xml_path):
                    with open(xml_path, 'r', encoding='utf-8', errors='replace') as f:
                        xml_content = f.read()
                    os.unlink(xml_path)
            except Exception:
                pass

            parsed = parse_nmap_xml(xml_content) if xml_content else {}
            scan_queue.put({'type': 'done', 'code': code, 'parsed': parsed})

        t = threading.Thread(target=read_output, args=(scan_process, tmp_xml), daemon=True)
        t.start()

        return jsonify({'ok': True, 'pid': scan_process.pid})


@app.route('/api/stream')
def stream():
    def generate():
        while True:
            try:
                item = scan_queue.get(timeout=20)
                yield f"data: {json.dumps(item)}\n\n"
                if item.get('type') in ('done', 'stopped'):
                    break
            except queue.Empty:
                yield ": keepalive\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype='text/event-stream',
        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'}
    )


@app.route('/api/stop', methods=['POST'])
def stop_scan():
    global scan_process
    with scan_lock:
        if scan_process and scan_process.poll() is None:
            scan_process.kill()
            scan_queue.put({'type': 'stopped'})
            return jsonify({'ok': True})
    return jsonify({'ok': False})


def parse_nmap_xml(xml_string):
    try:
        root = ET.fromstring(xml_string)
    except ET.ParseError:
        return {}

    result = {'hosts': [], 'stats': {}}

    runstats = root.find('runstats')
    if runstats is not None:
        finished = runstats.find('finished')
        if finished is not None:
            result['stats']['elapsed'] = finished.get('elapsed', '')
            result['stats']['summary'] = finished.get('summary', '')
        hosts_el = runstats.find('hosts')
        if hosts_el is not None:
            result['stats']['hosts_up'] = hosts_el.get('up', '0')
            result['stats']['hosts_down'] = hosts_el.get('down', '0')

    for host in root.findall('host'):
        h = {}
        status = host.find('status')
        h['state'] = status.get('state', 'unknown') if status is not None else 'unknown'

        h['addresses'] = []
        for addr in host.findall('address'):
            h['addresses'].append({
                'addr': addr.get('addr', ''),
                'type': addr.get('addrtype', ''),
                'vendor': addr.get('vendor', '')
            })

        ipv4 = next((a for a in h['addresses'] if a['type'] == 'ipv4'), None)
        h['ip'] = ipv4['addr'] if ipv4 else (h['addresses'][0]['addr'] if h['addresses'] else 'unknown')

        hostnames = host.find('hostnames')
        h['hostnames'] = []
        if hostnames is not None:
            h['hostnames'] = [hn.get('name', '') for hn in hostnames.findall('hostname')]

        h['ports'] = []
        ports_el = host.find('ports')
        if ports_el is not None:
            for port in ports_el.findall('port'):
                p = {
                    'portid': port.get('portid', ''),
                    'protocol': port.get('protocol', ''),
                    'state': '', 'service': '', 'product': '', 'version': '', 'extrainfo': ''
                }
                state_el = port.find('state')
                if state_el is not None:
                    p['state'] = state_el.get('state', '')
                svc_el = port.find('service')
                if svc_el is not None:
                    p['service'] = svc_el.get('name', '')
                    p['product'] = svc_el.get('product', '')
                    p['version'] = svc_el.get('version', '')
                    p['extrainfo'] = svc_el.get('extrainfo', '')
                h['ports'].append(p)

        h['os'] = []
        os_el = host.find('os')
        if os_el is not None:
            for osmatch in os_el.findall('osmatch'):
                h['os'].append({
                    'name': osmatch.get('name', ''),
                    'accuracy': osmatch.get('accuracy', '')
                })

        result['hosts'].append(h)

    return result


if __name__ == '__main__':
    def open_browser():
        time.sleep(1.2)
        webbrowser.open('http://127.0.0.1:5499')

    threading.Thread(target=open_browser, daemon=True).start()
    print("\n  Nmap UI running at http://127.0.0.1:5499\n")
    app.run(host='127.0.0.1', port=5499, debug=False, threaded=True)
