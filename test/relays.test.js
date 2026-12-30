"use strict";
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('crypto');
const dgram = require('dgram');
const { SrtpEncryptor, startOpusRelay } = require('../src/opusRtpRelay');
const { startVideoRelay } = require('../src/videoRelay');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const udp = () => new Promise((r) => { const s = dgram.createSocket('udp4'); s.got = []; s.on('message', (m, i) => s.got.push([Date.now(), m, i.port])); s.bind(0, '127.0.0.1', () => r(s)); });
const rtp = (seq, ts) => { const b = Buffer.alloc(200, 7); b[0] = 0x80; b[1] = 99; b.writeUInt16BE(seq, 2); b.writeUInt32BE(ts, 4); b.writeUInt32BE(1234, 8); return b; };

test('key derivation matches RFC 3711 appendix B.3', () => {
    const e = new SrtpEncryptor(Buffer.from('E1F97A0D3E018BE0D64FA32C06DE41390EC675AD498AFEEBB6960B3AABE6', 'hex'));
    assert.strictEqual(e.encKey.toString('hex'), 'c61e7a93744f39ee10734afe3ff7a087');
});
test('SRTCP round trip, and tampering is rejected', () => {
    const e = new SrtpEncryptor(crypto.randomBytes(30));
    const plain = crypto.randomBytes(28);
    const packet = e.protectRtcp(plain);
    assert.deepStrictEqual(e.unprotectRtcp(packet), plain);
    packet[12] ^= 1;
    assert.strictEqual(e.unprotectRtcp(packet), null);
});
test('video relay keeps every packet in order, spreads bursts and reads viewer reports', async () => {
    const key = crypto.randomBytes(30), viewer = await udp(), ffmpeg = await udp();
    const relay = await startVideoRelay({ target: '127.0.0.1', port: viewer.address().port, keySalt: key });
    try {
        for (let i = 0; i < 100; i++) ffmpeg.send(rtp(i, 0), relay.port, '127.0.0.1');
        await sleep(400);
        assert.deepStrictEqual(viewer.got.map((g) => g[1].readUInt16BE(2)), [...Array(100).keys()]);
        assert.ok(viewer.got[99][0] - viewer.got[0][0] >= 30, 'burst was not spread');
        assert.strictEqual(viewer.got[0][2], relay.returnPort);
        const rr = Buffer.alloc(32); rr[0] = 0x81; rr[1] = 201; rr.writeUInt16BE(7, 2); rr[12] = 64; rr.writeIntBE(9, 13, 3);
        const pli = Buffer.alloc(12); pli[0] = 0x81; pli[1] = 206; pli.writeUInt16BE(2, 2);
        viewer.send(new SrtpEncryptor(key).protectRtcp(Buffer.concat([rr, pli])), relay.returnPort, '127.0.0.1');
        viewer.send(crypto.randomBytes(60), relay.returnPort, '127.0.0.1');
        await sleep(100);
        assert.strictEqual(relay.stats.reports, 1);
        assert.strictEqual(relay.stats.lost, 9);
        assert.strictEqual(relay.stats.worstLossPct, 25);
        assert.strictEqual(relay.stats.keyframeRequests, 1);
    } finally { relay.close(); relay.close(); viewer.close(); ffmpeg.close(); }
});
test('audio relay sends sender reports on the negotiated clock', async () => {
    const key = crypto.randomBytes(30), viewer = await udp(), ffmpeg = await udp();
    const relay = await startOpusRelay({ target: '127.0.0.1', port: viewer.address().port, keySalt: key, sampleRateKhz: 16 });
    try {
        ffmpeg.send(rtp(1, 48000), relay.port, '127.0.0.1');
        await sleep(1200);
        const reports = viewer.got.filter((g) => g[1][1] === 200).map((g) => new SrtpEncryptor(key).unprotectRtcp(g[1]));
        assert.ok(reports.length >= 2 && reports.every(Boolean));
        const [a, b] = reports.map((r) => r.readUInt32BE(16));
        assert.ok(Math.abs(b - a - 8000) < 800, `clock advanced ${b - a} in 500 ms`);
    } finally { relay.close(); viewer.close(); ffmpeg.close(); }
});
