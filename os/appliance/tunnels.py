"""Fixed IPv4 peers. Private credentials never enter the web configuration."""
import ipaddress as ip
from pathlib import Path
import re
import subprocess as sp
import time

DEV={'openvpn':('OVPN','tun0'),'ipsec':('IPSEC','ipsec0')}
KEY=Path('/boot/ovpn.key')
CERT=Path('/boot/ovpn.crt')
PSK=Path('/boot/ike.hex')
OPENVPN_STATUS=Path('/run/pr0tect-openvpn.status')
PROCS={}

def run(*args):
    return sp.run(args,check=True,timeout=10,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.PIPE)

def enroll(writable,password):
    mode=input('1 OpenVPN certificate and fingerprint   2 Set IPsec key   Enter Back: ')
    if mode=='1':
        if not CERT.exists() and not KEY.exists():
            with writable():
                run('openssl','req','-new','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                    '-noenc','-subj','/CN=pr0tect-peer','-days','365','-keyout',str(KEY),'-out',str(CERT))
        print(run('openssl','x509','-in',str(CERT),'-noout','-fingerprint','-sha256','-enddate').stdout.decode())
        input('Exchange fingerprints over a trusted channel. Enter to return: ')
    elif mode=='2':
        secret=password('Paste a random 32-byte key as 64 hex digits: ')
        if not re.fullmatch('[0-9a-fA-F]{64}',secret) or secret!=password('Repeat key: '):
            raise ValueError('Invalid or mismatched key')
        if input('Replace IKE key on next network apply or reboot? [y/N] ').lower()=='y':
            with writable():
                tmp=PSK.with_suffix('.new')
                tmp.write_text(secret)
                tmp.replace(PSK)

def addresses(v):
    local=ip.IPv4Interface(v['address'])
    return str(local.ip),str(next(h for h in local.network.hosts() if h!=local.ip))

def validate(c):
    a=c.get('advanced',{})
    ports={x['external'] for x in c['forwards']}
    if 'vpn' in a:ports.add(a['vpn']['listen'])
    for kind in DEV.keys() & a.keys():
        v=a[kind]
        fields={'address','endpoint'}|({'fingerprint','role'} if kind=='openvpn' else set())
        if type(v)!=dict or set(v)!=fields or any(type(x)!=str for x in v.values()):
            raise ValueError('Invalid tunnel profile')
        host=ip.IPv4Address(v['endpoint'])
        local=ip.IPv4Interface(v['address'])
        if (host.is_unspecified or host.is_multicast or host.is_loopback or host.is_link_local or host.is_reserved
            or host==ip.IPv4Interface(c['wanIP']).ip or host in local.network or local.network.prefixlen!=30
            or local.ip not in local.network.hosts() or c.get('backups') or a.get('paths')):
            raise ValueError('Use one WAN, a distinct unicast peer and a usable /30 tunnel address')
        if ports.intersection({1194} if kind=='openvpn' else {500,4500}):
            raise ValueError('Tunnel port already assigned')
        if kind=='openvpn' and (v['role'] not in ('client','server') or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}',v['fingerprint'])):
            raise ValueError('Check TLS role and peer SHA-256 fingerprint')

def firewall(c,rule):
    for kind in DEV.keys() & c.get('advanced',{}).keys():
        v=c['advanced'][kind]
        peer=v['endpoint']
        local=ip.IPv4Interface(c['wanIP']).ip
        own,other=addresses(v)
        dev=DEV[kind][1]
        rule('forward',f'oifname != "{dev}" ip daddr {ip.IPv4Interface(v["address"]).network} counter drop')
        rule('forward',f'iifname "{dev}" ip saddr != {other} counter drop')
        for chain,field,src,dst in [('input','iifname',peer,local),('output','oifname',local,peer)]:
            match=f'{field} "{c["wan"]}" ip saddr {src} ip daddr {dst} '
            if kind=='ipsec':
                rule(chain,match+'ip protocol esp counter accept')
                rule(chain,match+'udp dport { 500, 4500 } counter accept')
            else:
                rule(chain,match+'udp sport 1194 udp dport 1194 counter accept')
            left,right=(other,own) if chain=='input' else (own,other)
            rule(chain,f'{field} "{dev}" ip saddr {left} ip daddr {right} icmp type {{ echo-request, echo-reply }} limit rate 5/second counter accept')

def ovpn(v,local):
    own,other=addresses(v)
    return ['openvpn','--dev','tun0','--disable-dco','--proto','udp4','--local',local,
        '--remote',v['endpoint'],'1194','--lport','1194','--ifconfig',own,other,
        '--tls-'+v['role'],'--tls-version-min','1.3','--peer-fingerprint',v['fingerprint'],
        '--cert',str(CERT),'--key',str(KEY),'--cipher','AES-256-GCM','--allow-compression','no',
        '--persist-key','--persist-tun','--ping','10','--ping-restart','60',
        '--status',str(OPENVPN_STATUS),'5','--status-version','3',
        *(['--dh','none'] if v['role']=='server' else [])]

def ike(v,local,secret):
    own,other=addresses(v)
    if not re.fullmatch('[0-9a-fA-F]{64}',secret):raise ValueError('Invalid IKE credential')
    return f"""connections {{
 peer {{
  version = 2
  local_addrs = {local}
  remote_addrs = {v['endpoint']}
  proposals = aes256gcm16-prfsha256-ecp256
  mobike = no
  dpd_delay = 30s
  local {{
   auth = psk
   id = {own}
  }}
  remote {{
   auth = psk
   id = {other}
  }}
  children {{
   link {{
    if_id_in = 31
    if_id_out = 31
    local_ts = 0.0.0.0/0
    remote_ts = 0.0.0.0/0
    esp_proposals = aes256gcm16-ecp256
    start_action = trap|start
    dpd_action = restart
   }}
  }}
 }}
}}
secrets {{
 ike-link {{
  id-1 = {own}
  id-2 = {other}
  secret = 0x{secret}
 }}
}}
"""

def start(c):
    local=str(ip.IPv4Interface(c['wanIP']).ip)
    a=c.get('advanced',{})
    if 'openvpn' in a:
        if not (KEY.exists() and CERT.exists()):raise ValueError('Create OpenVPN certificate on console 17')
        PROCS['openvpn']=sp.Popen(ovpn(a['openvpn'],local),stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    if 'ipsec' in a:
        if not PSK.exists():raise ValueError('Set IKE key on console 17')
        v=a['ipsec']
        run('/usr/bin/ip','link','add','ipsec0','type','xfrm','if_id','31')
        run('/usr/bin/ip','addr','add',v['address'],'dev','ipsec0')
        run('/usr/bin/ip','link','set','ipsec0','up')
        Path('/var/run').mkdir(mode=0o700,parents=True,exist_ok=True)
        PROCS['ipsec']=sp.Popen(['/usr/lib/ipsec/charon'],stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
        for _ in range(100):
            if Path('/var/run/charon.vici').exists():break
            time.sleep(.05)
        path=Path('/run/peer.conf')
        try:
            path.write_text(ike(v,local,PSK.read_text()))
            run('swanctl','--load-all','--file',str(path))
        finally:path.unlink(missing_ok=True)
    if PROCS:
        time.sleep(.25)
        if any(p.poll() is not None for p in PROCS.values()):raise ValueError('VPN daemon failed to start')

def stop():
    for p in PROCS.values():
        p.terminate()
        try:p.wait(5)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()
    PROCS.clear()


def ipsec_peer_state(output, profile):
    """Return only allowlisted state for the configured fixed IKEv2 peer.

    A daemon or XFRM interface alone is not evidence of authentication.
    Never return the raw swanctl output (identities, SPIs or other details).
    """
    if len(output) > 65536:
        return 'unavailable'
    _, remote_id = addresses(profile)
    remote_host = re.escape(profile['endpoint'])
    identity = re.escape(remote_id)
    # Each top-level SA starts at column zero. Rekey can overlap SAs;
    # only an authenticated matching parent with an installed child counts.
    blocks = re.split(r'(?m)(?=^[A-Za-z0-9_.-]+: #\d+,)', output)
    observed = False
    for block in blocks:
        if not re.match(r'^peer: #\d+, ESTABLISHED, IKEv2,', block):
            continue
        if not re.search(r"(?m)^  remote '" + identity + r"' @ " + remote_host + r"\[(?:500|4500)\]\s*$", block):
            continue
        observed = True
        if re.search(r'(?m)^  link: #\d+, reqid \d+, INSTALLED, TUNNEL, ESP:', block):
            return 'established'
    if observed:
        return 'ike-only'
    # An unexpected output format is not evidence of a disconnected peer.
    if output.strip() and not any(re.match(r'^peer: #\d+,', b) for b in blocks):
        return 'unavailable'
    return 'not-observed'



def openvpn_peer_state(output, profile):
    """Return counters only for the configured endpoint and assigned tunnel address."""
    import csv
    if len(output) > 65536:
        return {'peerState': 'unavailable', 'peerRx': None, 'peerTx': None}
    try:
        rows = list(csv.reader(output.splitlines()))
        if not any(row[:2] == ['HEADER', 'CLIENT_LIST'] for row in rows):
            return {'peerState': 'unavailable', 'peerRx': None, 'peerTx': None}
        _, expected_virtual = addresses(profile)
        expected_endpoint = profile['endpoint'] + ':1194'
        for row in rows:
            if not row or row[0] != 'CLIENT_LIST':
                continue
            # OpenVPN status v3 columns: common name, real address, virtual
            # IPv4, virtual IPv6, bytes received, bytes sent.
            if len(row) < 7:
                continue
            if row[2] != expected_endpoint or row[3] != expected_virtual:
                continue
            if not row[5].isdecimal() or not row[6].isdecimal():
                return {'peerState': 'unavailable', 'peerRx': None, 'peerTx': None}
            rx, tx = int(row[5]), int(row[6])
            if rx >= 2**64 or tx >= 2**64:
                return {'peerState': 'unavailable', 'peerRx': None, 'peerTx': None}
            return {'peerState': 'established', 'peerRx': rx, 'peerTx': tx}
        return {'peerState': 'not-observed', 'peerRx': None, 'peerTx': None}
    except (ValueError, csv.Error, IndexError):
        return {'peerState': 'unavailable', 'peerRx': None, 'peerTx': None}


def live_status(kind, profile, running):
    """Fresh local telemetry; no active probes, secrets or new listeners."""
    state = {'peerState': 'unavailable', 'rx': None, 'tx': None}
    if not running:
        state['peerState'] = 'stopped'
        return state
    device = DEV[kind][1]
    for key, counter in (('rx', 'rx_bytes'), ('tx', 'tx_bytes')):
        try:
            value = (Path('/sys/class/net') / device / 'statistics' / counter).read_text().strip()
            if re.fullmatch(r'[0-9]{1,20}', value) and int(value) < 2**64:
                state[key] = int(value)
        except (OSError, ValueError):
            pass
    if kind == 'ipsec':
        try:
            response = sp.run(['swanctl', '--list-sas', '--ike', 'peer'],
                              check=True, timeout=2, stdin=sp.DEVNULL,
                              stdout=sp.PIPE, stderr=sp.DEVNULL,
                              env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
            state['peerState'] = ipsec_peer_state(response.stdout.decode('ascii', errors='strict'), profile)
        except (OSError, ValueError, sp.SubprocessError):
            pass
    elif kind == 'openvpn':
        try:
            state.update(openvpn_peer_state(OPENVPN_STATUS.read_text(), profile))
        except (OSError, UnicodeError, ValueError):
            pass
    # Interface totals remain distinct from authenticated peer state.
    return state
