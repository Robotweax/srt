#!/usr/bin/env python3
"""Public C API, bidirectional encrypted rotation between isolated backend builds."""
import argparse
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

from interop_common import reserved_udp_ports

# One scenario exchanges 512 messages in each direction, one at a time, and its
# duration follows the host's timer wake-ups rather than its CPU: about one
# second on Linux runners and about 14 seconds on hosted macOS runners. The
# limit leaves room for a slow host without hiding a stuck peer for long.
SCENARIO_TIMEOUT_SECONDS=120

def run_scenario(caller, listener, environment, timeout=SCENARIO_TIMEOUT_SECONDS):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        commands = {'listener': listener, 'caller': caller}
        processes = {}

        def spawn(role):
            # Regular files keep both streams draining even while the parent
            # waits for readiness or for the other peer.
            with (root / f'{role}.stdout').open('wb') as out, (root / f'{role}.stderr').open('wb') as err:
                processes[role] = subprocess.Popen(commands[role], env=environment,
                                                   stdout=out, stderr=err)
            return processes[role]

        def output(role, stream):
            path = root / f'{role}.{stream}'
            return path.read_bytes().decode(errors='replace') if path.exists() else ''

        def remaining():
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            return left

        phase = 'listener readiness'
        deadline = time.monotonic() + timeout
        try:
            server = spawn('listener')
            # Read independently of the writer. A partial line is not ready.
            with (root / 'listener.stdout').open('rb') as stdout:
                line = bytearray()
                while True:
                    remaining()
                    exited = server.poll() is not None
                    line.extend(stdout.readline(4096))
                    if line.endswith(b'\n'):
                        if line.strip() != b'ready':
                            raise ValueError('unexpected listener readiness line')
                        break
                    if exited:
                        raise ValueError('listener exited before reporting ready')
                    time.sleep(min(0.01, remaining()))

            phase = 'caller completion'
            remaining()
            client = spawn('caller')
            if client.wait(timeout=remaining()) != 0:
                raise ValueError('caller exited unsuccessfully')
            phase = 'listener completion'
            if server.wait(timeout=remaining()) != 0:
                raise ValueError('listener exited unsuccessfully')

            phase = 'peer results'
            return tuple(json.loads(output(role, 'stdout').strip().splitlines()[-1])
                         for role in ('caller', 'listener'))
        except (TimeoutError, subprocess.TimeoutExpired):
            failure = f'{phase} did not finish within {timeout} seconds'
        except (OSError, ValueError, IndexError) as error:
            failure = f'{phase}: {error}'
        finally:
            states = {}
            for role, process in processes.items():
                status = process.poll()
                states[role] = status if status is not None else 'still running'
                if status is None:
                    process.kill()
            for process in processes.values():
                process.wait()

        details = [failure]
        for role, command in commands.items():
            details.extend([f"{role}_exit={states.get(role, 'not started')} {role}_args={command}",
                            f"{role} stdout:\n{output(role, 'stdout')}",
                            f"{role} stderr:\n{output(role, 'stderr')}"])
        raise RuntimeError('\n'.join(details))


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--mbedtls-peer', type=Path, required=True)
    parser.add_argument('--openssl-peer', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--acp1', action='store_true', help='Require experimental ACP1 on both peers')
    parser.add_argument('--rendezvous', action='store_true', help='Qualify ACP1 simultaneous-open peers')
    parser.add_argument('--group', choices=['broadcast','backup'], help='Qualify ACP1 group joins and replacements')
    args=parser.parse_args()
    if args.rendezvous and not args.acp1:
        parser.error('--rendezvous requires --acp1')
    if args.group and not args.acp1:
        parser.error('--group requires --acp1')
    environment=os.environ.copy()
    environment['SRT_INTEROP_PASSPHRASE']=secrets.token_hex(16)
    results=[]
    for mode in (['gcm'] if args.acp1 else ['ctr','gcm']):
        for auth in ([True] if args.acp1 else [False,True]):
            for key in [16,24,32]:
                for caller,listener in [(args.mbedtls_peer,args.openssl_peer),(args.openssl_peer,args.mbedtls_peer)]:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        probe.bind(('127.0.0.1',0))
                        port=probe.getsockname()[1]
                    print(f'{mode} auth={auth} key={key} caller={caller.parent.name}',flush=True)
                    common=[str(port),str(int(auth)),str(key),mode]
                    if args.acp1:
                        common.append('1')
                    server_args=['listener',*common]
                    client_args=['caller',*common]
                    if args.group:
                        server_args=[args.group+'-listener',*common]
                        client_args=[args.group+'-caller',*common]
                    if args.rendezvous:
                        # Keep the first path reserved while choosing replacement
                        # endpoints: a later ephemeral allocation may reuse a
                        # released first-path port, including the opposite peer's.
                        with reserved_udp_ports(4 if args.group else 2) as ports:
                            left_port,right_port=ports[:2]
                            if args.group:
                                second_left,second_right=ports[2:]
                        prefix='rdv-'+(args.group+'-' if args.group else '')
                        server_args=[prefix+'listener',str(right_port),*common[1:],str(left_port)]
                        client_args=[prefix+'caller',str(left_port),*common[1:],str(right_port)]
                        if args.group:
                            server_args.extend([str(second_right),str(second_left)])
                            client_args.extend([str(second_left),str(second_right)])
                    client_result, server_result = run_scenario(
                        [str(caller.resolve()), *client_args],
                        [str(listener.resolve()), *server_args], environment)
                    if args.acp1:
                        assert client_result['acp1'] and server_result['acp1']
                    if args.rendezvous:
                        assert client_result['rendezvous'] and server_result['rendezvous']
                    if args.group:
                        assert client_result['group']==server_result['group']==args.group
                    assert client_result['integrity'] and server_result['integrity']
                    assert {client_result['backend'],server_result['backend']}=={1,3}
                    results.append(dict(mode=mode,session_auth=auth,acp1=args.acp1,rendezvous=args.rendezvous,group=args.group,key_bytes=key,
                        caller_backend=client_result['backend'],listener_backend=server_result['backend'],
                        messages_each_direction=512,rotation_packets=32,integrity=True))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(results,indent=2)+'\n')
    print(f'{len(results)} bidirectional CTR/GCM, rotation and session-auth scenarios passed')

if __name__=='__main__':
    main()
