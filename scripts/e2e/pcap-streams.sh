#!/usr/bin/env bash
# E2E: bounded TCP reassembly with actual held socket observations.
# Uses offline Ethernet captures and OpenSSL ClientHello bytes. The socket
# fixture needs permission to bind an unused loopback address on TCP port 443.
set -euo pipefail

RANO="${RANO:-${E2E_RANO_DEBUG}}"
if [ ! -x "${RANO}" ]; then
  e2e_fail "Compiled pcap-enabled rano not found: ${RANO}"
fi

e2e_section "Split DNS/TLS records retain exact socket attribution"
python3 - "${RANO}" "${E2E_OUTPUT_DIR}" <<'PY' || e2e_fail "TCP stream attribution proof failed; inspect retained captures"
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
import select
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import time

binary = str(Path(sys.argv[1]).resolve())
root = Path(tempfile.mkdtemp(prefix='pcap-streams-', dir=sys.argv[2]))
print(f'retained stream fixtures={root}', flush=True)
holder_source = '''import json,os,socket,sys
listener=socket.socket();listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
listener.bind(('127.77.0.1',443));listener.listen()
client=socket.create_connection(listener.getsockname());accepted,_=listener.accept()
print(json.dumps({'pid':os.getpid(),'local':client.getsockname(),'remote':client.getpeername()}),flush=True)
sys.stdin.read(1)
'''
holder = subprocess.Popen(['python3', '-u', '-c', holder_source, 'claude'],
                          executable=sys.executable, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

def tls_hello(name):
    output = ssl.MemoryBIO()
    session = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), output, server_hostname=name)
    try:
        session.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return output.read()

def tls_records(hello, cuts):
    # Reframe an independently generated OpenSSL handshake without changing
    # any handshake bytes. Record and TCP segmentation are separate layers.
    assert hello[:3] in (b'\x16\x03\x01', b'\x16\x03\x03')
    length = int.from_bytes(hello[3:5], 'big')
    handshake = hello[5:5 + length]
    assert handshake[0] == 1 and int.from_bytes(handshake[1:4], 'big') + 4 == length
    result = bytearray()
    start = 0
    for end in [*cuts, len(handshake)]:
        assert start < end <= len(handshake)
        result.extend(b'\x16\x03\x03' + struct.pack('!H', end - start) + handshake[start:end])
        start = end
    return bytes(result)

def dns_question(name):
    encoded = b''.join(bytes([len(label)]) + label.encode('ascii') for label in name.split('.')) + b'\0'
    return encoded + struct.pack('!HH', 1, 1)

def dns_reply(name, address, ttl=300):
    message = (struct.pack('!HHHHHH', 1, 0x8180, 1, 1, 0, 0) + dns_question(name)
               + b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, ttl, 4)
               + socket.inet_aton(address))
    return struct.pack('!H', len(message)) + message

def tcp_frame(flow, sequence, payload=b'', flags=0x18, *, ack=0):
    source, source_port, destination, destination_port = flow
    transport = (struct.pack('!HHIIBBHHH', source_port, destination_port, sequence & 0xffffffff,
                             ack & 0xffffffff, 0x50, flags, 65535, 0, 0) + payload)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(transport), 1, 0x4000, 64, 6, 0,
                     socket.inet_aton(source), socket.inet_aton(destination))
    return bytes(12) + b'\x08\x00' + ip + transport

def segmented(flow, data, cuts, sequence=4000):
    packets = [tcp_frame(flow, sequence, flags=0x12 if flow[1] == 53 else 0x02)]
    start = 0
    for end in [*cuts, len(data)]:
        assert start < end <= len(data), 'invalid independent segment fixture'
        packets.append(tcp_frame(flow, sequence + 1 + start, data[start:end]))
        start = end
    return packets

def capture(label, packets, ages=None):
    path = root / f'{label}.pcap'
    now = time.time()
    with path.open('wb') as output:
        output.write(struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for index, packet in enumerate(packets):
            timestamp = now - (ages[index] if ages is not None else 0)
            seconds = int(timestamp)
            output.write(struct.pack('<IIII', seconds, int((timestamp - seconds) * 1_000_000),
                                     len(packet), len(packet)))
            output.write(packet)
    return path

def packet_time(fixture, index):
    # Read the independent capture's wire timestamp, without using rano's parser.
    with fixture.open('rb') as source:
        source.seek(24)
        for current in range(index + 1):
            header = source.read(16)
            assert len(header) == 16, 'capture omitted the expected first-byte packet'
            seconds, micros, length, _ = struct.unpack('<IIII', header)
            if current == index:
                return datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=micros)
            source.seek(length, 1)

def observe(label, fixture, expected_name, expected_source, mappings, executable=binary, *,
            rejected=None, first_byte_frame=None):
    database = root / f'{label}.sqlite'
    file_log = root / f'{label}.file.jsonl'
    args = [executable, '--no-config', '--pcap', '--once', '--no-dns', '--json', '--no-banner',
            '--no-descendants', '--pid', str(holder.pid), '--sqlite', str(database),
            '--log-file', str(file_log), '--log-format', 'json']
    result = subprocess.run(args, env=dict(os.environ, RANO_PCAP_FILE=str(fixture)),
                            capture_output=True, text=True, timeout=30)
    (root / f'{label}.stdout.jsonl').write_text(result.stdout)
    (root / f'{label}.stderr').write_text(result.stderr)
    assert result.returncode == 0, f'{label}: exit={result.returncode}, stderr={result.stderr}'
    stdout = [json.loads(line) for line in result.stdout.splitlines()]
    logged = [json.loads(line) for line in file_log.read_text().splitlines()]
    summaries = [row['summary'] for row in stdout if 'summary' in row]
    assert len(summaries) == 1 and summaries[0]['domain_mode'] == 'pcap', 'pcap-enabled binary required'
    summary = summaries[0]
    assert summary['connects'] == summary['active'] == 2 and summary['observation_errors'] == 0, summary
    assert [row['summary'] for row in logged if 'summary' in row] == summaries, 'file health differs'
    health = summary['pcap']
    assert health['offline'] and health['state'] == 'complete' and not health['unhealthy'], health
    assert health['mappings'] == health['delivered'] == health['drained'] == mappings, health
    assert health['mapping_lost'] == 0, health
    if rejected is not None:
        assert health['rejected_frames'] == rejected, f'{label}: unfinished stream accounting: {health}'
    for rows in [stdout, logged]:
        outgoing = [row for row in rows if row.get('event') == 'connect'
                    and row['local'] == local_endpoint and row['remote'] == remote_endpoint]
        assert len(outgoing) == 1, f'{label}: exact held client tuple absent'
        row = outgoing[0]
        assert row['pid'] == holder.pid and row['proto'] == 'tcp', row
        assert row['domain'] == expected_name and row.get('domain_source') == expected_source, row
        if expected_source is not None:
            evidence = json.loads(row['ownership_json'])['domain_evidence']
            assert evidence['capture_kind'] == 'offline', evidence
            if first_byte_frame is not None:
                captured = datetime.fromisoformat(evidence['captured_at'].replace('Z', '+00:00'))
                assert captured == packet_time(fixture, first_byte_frame), f'{label}: first-byte time differs: {evidence}'
    with sqlite3.connect(database) as connection:
        durable = connection.execute(
            "SELECT domain,domain_source FROM events WHERE event='connect' AND local_port=? AND remote_port=443",
            (ready['local'][1],),
        ).fetchall()
        assert durable == [(expected_name, expected_source)], f'{label}: SQLite attribution differs: {durable}'
    receipt = {'label': label, 'binary': executable, 'pcap_sha256': hashlib.sha256(fixture.read_bytes()).hexdigest(),
               'expected_domain': expected_name, 'expected_source': expected_source,
               'first_byte_frame': first_byte_frame, 'summary': summary}
    (root / f'{label}.receipt.json').write_text(json.dumps(receipt, indent=2))
    print(f'PASS {label}: held tuple={local_endpoint}->{remote_endpoint}, domain={expected_name}, mappings={mappings}', flush=True)

try:
    assert select.select([holder.stdout], [], [], 5)[0], 'loopback443 socket fixture not ready'
    readiness = holder.stdout.readline()
    assert readiness, f'cannot bind loopback443 fixture: {holder.stderr.read()}'
    ready = json.loads(readiness)
    assert ready['pid'] == holder.pid and ready['remote'] == ['127.77.0.1', 443], ready
    (root / 'holder-ready.json').write_text(json.dumps(ready))
    local_endpoint = f"{ready['local'][0]}:{ready['local'][1]}"
    remote_endpoint = '127.77.0.1:443'
    flow = (*ready['local'], *ready['remote'])
    dns_flow = ('192.0.2.53', 53, '127.0.0.1', 53000)
    hello = tls_hello('split.fixture.test')
    split_tls = segmented(flow, hello, [2, 5, 37])
    tls_fixture = capture('split-tls', split_tls)
    observe('split-tls', tls_fixture, 'split.fixture.test', 'sni', 1)
    observe('tls-sequence-wrap', capture('tls-sequence-wrap', segmented(flow, hello, [2, 5], 0xfffffffe)),
            'split.fixture.test', 'sni', 1)
    observe('tls-retransmission', capture('tls-retransmission', [*split_tls[:2], split_tls[1], *split_tls[2:]]),
            'split.fixture.test', 'sni', 1)
    observe('complete-without-syn', capture('complete-without-syn', [tcp_frame(flow, 100, hello)]),
            'split.fixture.test', 'sni', 1)
    observe('split-without-syn', capture('split-without-syn', split_tls[1:]), 'unknown', None, 0)
    unfinished_tls = capture('unfinished-tls-at-eof', split_tls[:-1])
    observe('unfinished-tls-at-eof', unfinished_tls, 'unknown', None, 0, rejected=1)
    observe('empty-capture-control', capture('empty-capture-control', []), 'unknown', None, 0, rejected=0)
    observe('completed-tls-control', tls_fixture, 'split.fixture.test', 'sni', 1, rejected=0)

    records = tls_records(hello, [1, 2, 3, 37, len(hello) - 12])
    record_packets = segmented(flow, records, [2, 7, 13, len(records) - 3])
    record_fixture = capture('multi-record-tls', record_packets)
    observe('multi-record-tls', record_fixture, 'split.fixture.test', 'sni', 1)
    complete_record_fixture = capture('multi-record-without-syn', [tcp_frame(flow, 100, records)])
    observe('multi-record-without-syn', complete_record_fixture, 'split.fixture.test', 'sni', 1)
    observe('multi-record-incomplete', capture('multi-record-incomplete', record_packets[:-1]),
            'unknown', None, 0)
    observe('multi-record-without-syn-is-incomplete',
            capture('multi-record-without-syn-is-incomplete', record_packets[1:]), 'unknown', None, 0)
    interrupted = tls_records(hello, [3])
    interrupted = interrupted[:8] + b'\x14\x03\x03\x00\x01\x01' + interrupted[8:]
    observe('multi-record-interleaving', capture('multi-record-interleaving',
            segmented(flow, interrupted, [2, 10])), 'unknown', None, 0)

    record_baseline = os.environ.get('RANO_PCAP_RECORD_BASELINE')
    if record_baseline:
        reference = str(Path(record_baseline).resolve())
        observe('baseline-multi-record-tls', record_fixture, 'unknown', None, 0, reference)
        observe('baseline-multi-record-without-syn', complete_record_fixture, 'unknown', None, 0, reference)
        observe('baseline-single-record-control', tls_fixture, 'split.fixture.test', 'sni', 1, reference)
        print('PASS same-capture baseline lacks multi-record SNI; single-record control remains valid', flush=True)

    conflicting = tcp_frame(flow, 4001, b'\x17' + hello[1:2])
    observe('conflicting-overlap', capture('conflicting-overlap', [*split_tls[:2], conflicting, *split_tls[2:]]),
            'unknown', None, 0)
    observe('gap-does-not-restart-parser', capture('gap-does-not-restart-parser',
            [*split_tls[:2], tcp_frame(flow, 5000, hello)]), 'unknown', None, 0)
    fresh = tls_hello('new-generation.fixture.test')
    observe('new-syn-resets-partial', capture('new-syn-resets-partial',
            [*split_tls[:3], *segmented(flow, fresh, [3, 9], 9000)]), 'new-generation.fixture.test', 'sni', 1)

    reply = dns_reply('dns-split.fixture.test', ready['remote'][0])
    extra = dns_reply('unrelated.fixture.test', '192.0.2.9')
    split_dns = segmented(dns_flow, reply + extra, [1, 11, len(reply) + 1])
    dns_fixture = capture('split-dns', split_dns)
    observe('split-dns', dns_fixture, 'dns-split.fixture.test', 'dns', 2)
    # Record a normal transaction across a re-opened resolver connection.
    # Remove only the request record to simulate a capture gap. The wire
    # acknowledgement in the response still covers the missing request.
    client = (*dns_flow[2:], *dns_flow[:2])
    name = 'paired.fixture.test'
    query = struct.pack('!HHHHHH', 1, 0x0100, 1, 0, 0, 0) + dns_question(name)
    query = struct.pack('!H', len(query)) + query
    response = dns_reply(name, ready['remote'][0])
    def paired_exchange(client_isn, server_isn):
        consumed = client_isn + 1 + len(query)
        return [
            tcp_frame(client, client_isn, flags=0x02),
            tcp_frame(dns_flow, server_isn, flags=0x12, ack=client_isn + 1),
            tcp_frame(client, client_isn + 1, query, ack=server_isn + 1),
            tcp_frame(dns_flow, server_isn + 1, response[:9], ack=consumed),
            tcp_frame(dns_flow, server_isn + 10, response[9:], ack=consumed),
        ]
    closed = [tcp_frame(client, 2000, flags=0x02), tcp_frame(dns_flow, 4000, flags=0x12, ack=2001),
              tcp_frame(client, 2001, flags=0x14, ack=4001)]
    paired = paired_exchange(0xfffffff0, 8000)
    observe('dns-paired-request', capture('dns-paired-request', closed + paired), name, 'dns', 1,
            rejected=0, first_byte_frame=6)
    # The client reuses its sequence space, but the resolver changed ISN.
    # A delayed request from the old connection has the right sequence and
    # length. Its ACK must not authorize an otherwise contiguous response tail.
    # Exercise a complete request already consumed before the SYN/ACK too.
    request_ack_baseline = os.environ.get('RANO_PCAP_REQUEST_ACK_BASELINE')
    opening, handshake, _, _, tail = paired_exchange(2000, 8000)
    prefix = tcp_frame(dns_flow, 8001, response[:9], ack=2001)
    for early in (False, True):
        for case, ack, flags in [('valid', 8001, 0x18), ('stale', 4001, 0x18),
                                 ('ahead', 8002, 0x18), ('missing', 8001, 0x08)]:
            label = f'dns-request-ack-{case}-{"early" if early else "ordered"}'
            request = tcp_frame(client, 2001, query, flags, ack=ack)
            pair = [request, handshake] if early else [handshake, request]
            fixture = capture(label, [*closed, opening, *pair, prefix, tail])
            if case == 'valid':
                observe(label, fixture, name, 'dns', 1, rejected=0, first_byte_frame=6)
            else:
                observe(label, fixture, 'unknown', None, 0, rejected=2)
            if request_ack_baseline:
                observe(f'baseline-{label}', fixture, name, 'dns', 1,
                        str(Path(request_ack_baseline).resolve()), rejected=0, first_byte_frame=6)
    missing_query = closed + paired[:2] + paired[3:]
    missing_fixture = capture('dns-paired-request-gap', missing_query)
    observe('dns-paired-request-gap', missing_fixture, 'unknown', None, 0, rejected=1)
    recovered = capture('dns-paired-fresh-handshake', missing_query + paired_exchange(12000, 16000))
    observe('dns-paired-fresh-handshake', recovered, name, 'dns', 1, rejected=1,
            first_byte_frame=len(missing_query) + 3)
    # Omit the next client SYN. The resolver reuses its sequence space, but
    # the new SYN/ACK and contiguous request still bound its response ACKs.
    old_name = 'retire.fixture.test'
    old_response = dns_reply(old_name, ready['remote'][0])
    old_query = query.replace(dns_question(name), dns_question(old_name))
    assert old_query != query and len(old_query) == len(query) and len(old_response) == len(response)
    old_ack = 2001 + len(old_query)
    retired = [*closed[:2], tcp_frame(client, 2001, old_query, ack=4001),
               tcp_frame(dns_flow, 4001, old_response[:9], ack=old_ack),
               tcp_frame(client, old_ack, flags=0x14, ack=4010)]
    # Both initial sequence numbers and the request length repeat. Transport
    # checks cannot distinguish these two messages. The replacement request
    # still tells us the expected ID, name, type and class.
    transaction_baseline = os.environ.get('RANO_PCAP_TRANSACTION_BASELINE')
    changed_type = response.replace(dns_question(name), dns_question(name)[:-4] + b'\x00\xff\x00\x01')
    changed_id = response[:2] + b'\x00\x02' + response[4:]
    for case, answer, cut, previous_name in [
        ('name', old_response, 9, old_name), ('type', changed_type, 9, name),
        ('id', changed_id, 2, name), ('valid', response, 9, name)
    ]:
        label = f'dns-reused-transaction-{case}'
        assert response[:cut] == answer[:cut] and len(answer) == len(response)
        prefix = tcp_frame(dns_flow, 4001, response[:cut], ack=old_ack)
        suffix = tcp_frame(dns_flow, 4001 + cut, answer[cut:], ack=old_ack)
        frames = retired + paired_exchange(2000, 4000)[:3] + [prefix, suffix]
        fixture = capture(label, frames)
        if case == 'valid':
            observe(label, fixture, name, 'dns', 1, rejected=1, first_byte_frame=8)
        else:
            observe(label, fixture, 'unknown', None, 0, rejected=2)
            # A rejected reply cannot spend the outstanding transaction or
            # discard an independently framed correct answer that follows it.
            recover = frames + [tcp_frame(dns_flow, 4001 + len(answer), response, ack=old_ack)]
            observe(label + '-recover', capture(label + '-recover', recover), name, 'dns', 1,
                    rejected=2, first_byte_frame=10)
        if transaction_baseline:
            observe('baseline-' + label, fixture, previous_name, 'dns', 1,
                    str(Path(transaction_baseline).resolve()), rejected=1, first_byte_frame=8)
    unpaired = retired + paired_exchange(500, 4000)[1:]
    observe('dns-unpaired-syn', capture('dns-unpaired-syn', unpaired), name, 'dns', 1,
            rejected=2, first_byte_frame=7)  # retired prefix and unanchored request
    stale_tail = tcp_frame(dns_flow, 4010, old_response[9:], ack=old_ack)
    stale_fixture = capture('dns-unpaired-stale-tail', unpaired[:-1] + [stale_tail])
    observe('dns-unpaired-stale-tail', stale_fixture, 'unknown', None, 0, rejected=3)
    unpaired_baseline = os.environ.get('RANO_PCAP_UNPAIRED_ACK_BASELINE')
    if unpaired_baseline:
        observe('baseline-dns-unpaired-stale-tail', stale_fixture, old_name, 'dns', 1,
                str(Path(unpaired_baseline).resolve()), rejected=2, first_byte_frame=7)
    paired_baseline = os.environ.get('RANO_PCAP_PAIRED_ACK_BASELINE')
    if paired_baseline:
        observe('baseline-dns-paired-request-gap', missing_fixture, name, 'dns', 1,
                str(Path(paired_baseline).resolve()), rejected=0, first_byte_frame=5)
    unfinished_dns = capture('unfinished-dns-at-eof', split_dns[:3])
    observe('unfinished-dns-at-eof', unfinished_dns, 'unknown', None, 0, rejected=1)
    # These pcaps contain exactly the same OpenSSL/DNS bytes as the ordered
    # positive controls. Only TCP arrival order and capture times differ.
    reordered_tls = [split_tls[0], split_tls[4], *split_tls[1:4]]
    reorder_tls_fixture = capture('out-of-order-tls', reordered_tls, [2, 2, 1, .5, 0])
    observe('out-of-order-tls', reorder_tls_fixture, 'split.fixture.test', 'sni', 1,
            rejected=0, first_byte_frame=2)
    reordered_dns = [split_dns[index] for index in (0, 4, 2, 1, 3)]
    reorder_dns_fixture = capture('out-of-order-dns', reordered_dns, [2, 2, 1.5, 1, 0])
    observe('out-of-order-dns', reorder_dns_fixture, 'dns-split.fixture.test', 'dns', 2,
            rejected=0, first_byte_frame=3)

    wrapped = segmented(flow, hello, [2, 5, 37], 0xfffffffe)
    observe('out-of-order-sequence-wrap', capture('out-of-order-sequence-wrap',
            [wrapped[0], wrapped[4], *wrapped[1:4]]), 'split.fixture.test', 'sni', 1, rejected=0)
    observe('out-of-order-identical-retransmission', capture('out-of-order-identical-retransmission',
            [split_tls[0], split_tls[4], split_tls[4], *split_tls[1:4]]),
            'split.fixture.test', 'sni', 1, rejected=0)
    observe('out-of-order-multi-record-tls', capture('out-of-order-multi-record-tls',
            [record_packets[0], record_packets[5], *record_packets[1:5]]),
            'split.fixture.test', 'sni', 1, rejected=0)

    assert len(hello) > 97, 'OpenSSL ClientHello is too short for independent overlap ranges'
    queued = tcp_frame(flow, 4001 + 37, hello[37:97])
    overlap = tcp_frame(flow, 4001 + 67, hello[67:])
    prefix = tcp_frame(flow, 4001, hello[:37])
    observe('out-of-order-compatible-overlap', capture('out-of-order-compatible-overlap',
            [split_tls[0], queued, overlap, prefix]), 'split.fixture.test', 'sni', 1, rejected=0)
    different = bytes([hello[67] ^ 0x20]) + hello[68:]
    # The conflicting byte arrives before any contiguous ClientHello exists.
    # Filling the gap and replaying a whole hello must not revive that epoch.
    observe('out-of-order-conflicting-overlap', capture('out-of-order-conflicting-overlap',
            [split_tls[0], queued, tcp_frame(flow, 4001 + 67, different), prefix,
             tcp_frame(flow, 4001, hello)]), 'unknown', None, 0, rejected=1)

    # A self-contained valid message still supplies no evidence while its
    # preceding stream bytes are missing. EOF must account for that queue.
    observe('pending-only-tls-at-eof', capture('pending-only-tls-at-eof',
            [split_tls[0], tcp_frame(flow, 4101, hello)]), 'unknown', None, 0, rejected=1)
    observe('pending-only-dns-at-eof', capture('pending-only-dns-at-eof',
            [split_dns[0], tcp_frame(dns_flow, 4101, reply)]), 'unknown', None, 0, rejected=1)
    observe('out-of-order-without-syn', capture('out-of-order-without-syn', reordered_tls[1:]),
            'unknown', None, 0)

    # Thirty-three separated bytes exceed the supported 32 queued ranges.
    # Likewise a future segment beyond 256 KiB cannot become trusted later.
    separated = [tcp_frame(flow, 4001 + offset, hello[offset:offset + 1])
                 for offset in range(2, 68, 2)]
    observe('out-of-order-range-limit', capture('out-of-order-range-limit',
            [split_tls[0], *separated, tcp_frame(flow, 4001, hello)]), 'unknown', None, 0, rejected=1)
    observe('out-of-order-gap-limit', capture('out-of-order-gap-limit',
            [split_tls[0], tcp_frame(flow, 4001 + 256 * 1024 + 1, hello[:2]),
             tcp_frame(flow, 4001, hello)]), 'unknown', None, 0, rejected=1)

    reorder_baseline = os.environ.get('RANO_PCAP_REORDER_BASELINE')
    if reorder_baseline:
        reference = str(Path(reorder_baseline).resolve())
        observe('baseline-out-of-order-tls', reorder_tls_fixture, 'unknown', None, 0, reference, rejected=1)
        observe('baseline-out-of-order-dns', reorder_dns_fixture, 'unknown', None, 0, reference, rejected=1)
        observe('baseline-ordered-tls-control', tls_fixture, 'split.fixture.test', 'sni', 1, reference, rejected=0)
        observe('baseline-ordered-dns-control', dns_fixture, 'dns-split.fixture.test', 'dns', 2, reference, rejected=0)
        print('PASS same-capture baseline rejects reordered DNS/TLS; both ordered controls retain attribution', flush=True)

    expired = segmented(dns_flow, dns_reply('expired.fixture.test', ready['remote'][0], ttl=1), [1])
    observe('dns-first-byte-ttl', capture('dns-first-byte-ttl', expired, [10, 10, 0]), 'unknown', None, 1)
    observe('offline-idle-expiry', capture('offline-idle-expiry', expired, [40, 40, 0]), 'unknown', None, 0)

    # Independent resolver connections let a short-lived refresh be delivered
    # before an earlier, longer-lived reply. Attribution follows capture time.
    revised_name = 'revised.fixture.test'
    revision_baseline = os.environ.get('RANO_PCAP_DNS_REVISION_BASELINE')
    for kind, ttl in [('withdrawn', 0), ('expired-refresh', 1)]:
        label = f'dns-reordered-{kind}'
        packets = [
            tcp_frame((*dns_flow[:3], 53001 + index), 100, dns_reply(revised_name, ready['remote'][0], lifetime))
            for index, lifetime in enumerate([300, ttl, 300, 300])
        ]
        fixture = capture(label, packets[:3], [20, 10, 15])
        observe(label, fixture, 'unknown', None, 3)
        if revision_baseline:
            observe(f'baseline-{label}', fixture, revised_name, 'dns', 3,
                    str(Path(revision_baseline).resolve()), first_byte_frame=2)
        fresh_label = f'{label}-fresh'
        observe(fresh_label, capture(fresh_label, packets, [20, 10, 15, 1]),
                revised_name, 'dns', 4, first_byte_frame=3)

    baseline = os.environ.get('RANO_PCAP_STREAM_BASELINE')
    if baseline:
        observe('baseline-split-tls', tls_fixture, 'unknown', None, 0, str(Path(baseline).resolve()))
        observe('baseline-split-dns', dns_fixture, 'unknown', None, 0, str(Path(baseline).resolve()))
        print('PASS same-capture compiled baseline misses split DNS/TLS evidence; candidate resolves real held socket', flush=True)
    finalization_baseline = os.environ.get('RANO_PCAP_FINALIZATION_BASELINE')
    if finalization_baseline:
        reference = str(Path(finalization_baseline).resolve())
        observe('baseline-unfinished-tls', unfinished_tls, 'unknown', None, 0, reference, rejected=0)
        observe('baseline-unfinished-dns', unfinished_dns, 'unknown', None, 0, reference, rejected=0)
        observe('baseline-completed-control', tls_fixture, 'split.fixture.test', 'sni', 1, reference, rejected=0)
        print('PASS baseline silently discards unfinished streams; candidate accounts for them exactly once', flush=True)
finally:
    holder.stdin.close()
    try:
        holder.wait(timeout=5)
    except subprocess.TimeoutExpired:
        holder.kill()
        holder.wait(timeout=5)
PY

e2e_info "TCP stream boundaries, provenance, reuse, expiry and durable attribution passed"
