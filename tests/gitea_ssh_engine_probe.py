#!/usr/bin/env python3
"""Real shipped CrowdSec parser/scenario replay in an isolated --network none container.
No host firewall access. Fixtures are normalized session events, not synthetic sshd logs.
"""
import datetime
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
IMAGE = os.environ.get('CROWDSEC_TEST_IMAGE', '8d7a9ff8a812cd683ba13193922d74491830b7d2bf0f9b9e2ccea8deba3f089b')

def run(*args, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    if check and p.returncode:
        raise AssertionError(str(args[:5])+'\n'+p.stdout+p.stderr)
    return p


def main():
    name = 'guardian-gitea-rules-'+uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory(prefix=name+'-', dir=os.environ['TMPDIR']) as td:
        folder = Path(td)
        at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        rows = []
        for ip in ('198.51.100.111', '2001:db8::111'):
            for i in range(6):
                rows.append({'schema':'ns8.gitea.ssh.v1','source_ip':ip,'id':str(uuid.uuid5(uuid.NAMESPACE_URL, ip+str(i))),'occurred_at':at})
        # A replay of one event must not fill a distinct-session bucket.
        duplicate = {'schema':'ns8.gitea.ssh.v1','source_ip':'198.51.100.112','id':str(uuid.uuid5(uuid.NAMESPACE_URL,'duplicate')),'occurred_at':at}
        rows += [duplicate]*8
        # An application cannot spoof this source merely by printing similar JSON.
        rows += [dict(duplicate, schema='forged-app-line', source_ip='198.51.100.113') for _ in range(8)]
        rows += [dict(duplicate, source_ip='198.51.100.114\n198.51.100.115') for _ in range(8)]
        fixture = folder/'ssh.jsonl'
        stamp = datetime.datetime.now().strftime('%b %d %H:%M:%S')
        # journald/syslog framing, exactly as the journalctl datasource delivers the host unit's message.
        fixture.write_text(''.join('%s host gitea-ssh-audit[42]: %s\n' % (stamp, json.dumps(row)) for row in rows))
        # Same JSON from another program must never count.
        forged_program = folder/'forged.log'
        forged_program.write_text(''.join('%s host gitea-app[42]: %s\n' % (stamp, json.dumps(dict(rows[0], source_ip='198.51.100.120'))) for _ in range(8)))
        (folder/'config.yaml.local').write_text(json.dumps({'api':{'server':{'listen_uri':'127.0.0.1:8080'}}}))
        (folder/'local_api_credentials.yaml.local').write_text('url: http://127.0.0.1:8080/\n')
        (folder/'acquis.yaml').write_text(json.dumps({'source':'file','filenames':['/var/log/empty.log'],'labels':{'type':'syslog'}}))
        (folder/'profiles.yaml').write_text(json.dumps({'name':'test-ban','filters':["Alert.Remediation == true && Alert.GetScope() == 'Ip'"], 'decisions':[{'type':'ban','duration':'2h'}],'on_success':'break'}))
        try:
            run('podman','create','--name',name,'--network','none','-v',name+':/var/lib/crowdsec/data',
                '-e','DISABLE_ONLINE_API=true','-e','NO_HUB_UPGRADE=true','-e','CUSTOM_HOSTNAME=gitea-test',
                '--entrypoint','/bin/bash','-v',str(ROOT/'imageroot/crowdsec/offline-start.sh')+':/offline-start.sh:ro',
                IMAGE,'/offline-start.sh')
            run('podman','cp',str(ROOT/'imageroot/crowdsec')+'/.',name+':/etc/crowdsec/')
            for filename in ('config.yaml.local','local_api_credentials.yaml.local','acquis.yaml','profiles.yaml'):
                run('podman','cp',str(folder/filename),name+':/etc/crowdsec/'+filename)
            run('podman','cp',str(fixture),name+':/var/log/ssh.jsonl')
            run('podman','cp',str(forged_program),name+':/var/log/forged.log')
            run('podman','start',name)
            for _ in range(60):
                if run('podman','exec',name,'cscli','lapi','status',check=False).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise AssertionError(run('podman','logs',name).stdout)
            # Wrong acquisition labels must yield no decision even for valid JSON.
            wrong = run('podman','exec',name,'crowdsec','-c','/etc/crowdsec/config.yaml',
                        '-dsn','file:///var/log/ssh.jsonl','-type','syslog','-label','ns8_source:app-stdout','-label','ns8_module:gitea1','-no-api')
            run('podman','exec',name,'crowdsec','-c','/etc/crowdsec/config.yaml','-dsn','file:///var/log/forged.log','-type','syslog','-label','ns8_source:gitea-ssh','-label','ns8_module:gitea1','-no-api')
            before = json.loads(run('podman','exec',name,'cscli','alerts','list','-o','json').stdout) or []
            assert not before, before
            correct = run('podman','exec',name,'crowdsec','-c','/etc/crowdsec/config.yaml',
                          '-dsn','file:///var/log/ssh.jsonl','-type','syslog','-label','ns8_source:gitea-ssh','-label','ns8_module:gitea1','-no-api')
            alerts = json.loads(run('podman','exec',name,'cscli','alerts','list','-o','json').stdout) or []
            got = {(decision['value'],decision['scenario']) for alert in alerts for decision in alert.get('decisions') or []}
            assert got == {('198.51.100.111','ns8/gitea-ssh-bf'),('2001:db8::111','ns8/gitea-ssh-bf')}, got
            print(json.dumps({'decisions':sorted(got),'wrong_source_decisions':len(before),
                              'duplicate_schema_newline_controls':'not banned','network':'none','image':IMAGE}, indent=2))
        finally:
            run('podman','rm','-f','-v',name,check=False)
            assert run('podman','container','exists',name,check=False).returncode == 1
            run('podman','volume','rm','-f',name,check=False)
            assert run('podman','volume','exists',name,check=False).returncode == 1

if __name__ == '__main__':
    main()
