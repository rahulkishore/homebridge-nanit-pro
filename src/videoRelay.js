"use strict";
// Video relay for HomeKit.
//
// ffmpeg writes a whole keyframe to the network at once (often 100 packets back to back), which
// Wi-Fi viewers drop; a lost packet freezes the picture until the next keyframe. ffmpeg therefore
// sends its (already SRTP-protected) video to a loopback port here, and this module forwards it to
// the HomeKit client evenly spaced. It uses the port HomeKit was told to send RTCP to, so it also
// reads the viewer's receiver reports and can say how much video was really lost on the way.
Object.defineProperty(exports, "__esModule", { value: true });
exports.startVideoRelay = void 0;
const dgram = require("dgram");
const { SrtpEncryptor } = require("./opusRtpRelay");
const BURST = 6; // packets sent per tick
const TICK_MS = 3; // about 20 Mbit/s peak, so a keyframe takes some 25 ms
// Resolves to { port, returnPort, stats, close() }: ffmpeg sends to 127.0.0.1:<port>, and
// <returnPort> is the port to give HomeKit in the prepare response.
async function startVideoRelay({ target, port, keySalt, onError }) {
    const crypto = new SrtpEncryptor(keySalt);
    const inSock = dgram.createSocket({ type: 'udp4', recvBufferSize: 1 << 20 });
    const outSock = dgram.createSocket(target.includes(':') ? 'udp6' : 'udp4');
    const stats = { packets: 0, maxQueue: 0, reports: 0, lost: 0, worstLossPct: 0, keyframeRequests: 0, nacks: 0 };
    const queue = [];
    let timer = null;
    let closed = false;
    let senderPort = null; // lock onto ffmpeg's RTP source port; its RTCP comes from another one
    const fail = (err) => { if (onError) onError(err); };
    const close = () => {
        if (closed) return;
        closed = true;
        clearTimeout(timer);
        queue.length = 0;
        try { inSock.close(); } catch (_) { }
        try { outSock.close(); } catch (_) { }
    };
    const pump = () => {
        timer = null;
        if (closed) return;
        for (let i = 0; i < BURST && queue.length > 0; i++) {
            outSock.send(queue.shift(), port, target, (err) => { if (err && !closed) fail(err); });
        }
        if (queue.length > 0) timer = setTimeout(pump, TICK_MS);
    };
    inSock.on('message', (msg, rinfo) => {
        if (closed || msg.length < 12 || (msg[0] >> 6) !== 2) return;
        if (!(msg[1] >= 200 && msg[1] <= 204)) {
            if (senderPort === null) senderPort = rinfo.port;
            else if (rinfo.port !== senderPort) return;
            stats.packets++;
        }
        queue.push(msg);
        stats.maxQueue = Math.max(stats.maxQueue, queue.length);
        if (!timer) timer = setTimeout(pump, 0);
    });
    outSock.on('message', (msg) => {
        const rtcp = crypto.unprotectRtcp(msg);
        if (rtcp) readRtcp(rtcp, stats);
    });
    const bind = (sock, ...args) => new Promise((resolve, reject) => {
        sock.once('error', reject);
        sock.bind(...args, () => {
            sock.removeListener('error', reject);
            sock.on('error', fail);
            resolve();
        });
    });
    try {
        await bind(inSock, 0, '127.0.0.1');
        await bind(outSock, 0);
    }
    catch (err) {
        close();
        throw err;
    }
    return { port: inSock.address().port, returnPort: outSock.address().port, stats, close };
}
exports.startVideoRelay = startVideoRelay;
// Walks a compound RTCP packet and adds what the viewer reports to stats.
function readRtcp(rtcp, stats) {
    for (let at = 0; at + 4 <= rtcp.length;) {
        const count = rtcp[at] & 0x1f;
        const type = rtcp[at + 1];
        const end = at + 4 * (rtcp.readUInt16BE(at + 2) + 1);
        if (end > rtcp.length) return;
        if (type === 200 || type === 201) { // sender / receiver report
            const block = at + (type === 200 ? 28 : 8);
            if (count > 0 && block + 24 <= end) {
                stats.reports++;
                stats.worstLossPct = Math.max(stats.worstLossPct, Math.round(rtcp[block + 4] * 100 / 256));
                stats.lost = Math.max(stats.lost, rtcp.readIntBE(block + 5, 3));
            }
        }
        else if (type === 206 && (count === 1 || count === 4)) { // PLI / FIR
            stats.keyframeRequests++;
        }
        else if (type === 205 && count === 1) {
            stats.nacks++;
        }
        at = end;
    }
}
