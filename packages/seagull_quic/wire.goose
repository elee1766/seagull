// RFC 9000 QUIC wire format: variable-length integers, sharded Connection IDs,
// Long/Short packet headers, and variable-mode QuicFrame.. batch codec.
namespace seagull_quic;

// ---- QUIC Protocol Constants (RFC 9000) ----
const QUIC_VERSION_1: u32 = 0x00000001;
const QUIC_VERSION_2: u32 = 0x6B3343CF;

const QUIC_VARINT_1_MAX: u64 = 63;
const QUIC_VARINT_2_MAX: u64 = 16383;
const QUIC_VARINT_4_MAX: u64 = 1073741823;
const QUIC_VARINT_MAX:   u64 = 4611686018427387903; // (1 << 62) - 1

const MAX_CID_LEN:     u8 = 20;
const SHARDED_CID_LEN: u8 = 16;

// Frame type wire identifiers (RFC 9000 Section 19)
const FRAME_PADDING:             u64 = 0x00;
const FRAME_PING:                u64 = 0x01;
const FRAME_ACK:                 u64 = 0x02;
const FRAME_ACK_ECN:             u64 = 0x03;
const FRAME_CRYPTO:              u64 = 0x06;
const FRAME_STREAM_BASE:         u64 = 0x08;
const FRAME_STREAM_MAX:          u64 = 0x0F;
const FRAME_MAX_DATA:            u64 = 0x10;
const FRAME_MAX_STREAM_DATA:     u64 = 0x11;
const FRAME_CONN_CLOSE_TRANS:    u64 = 0x1C;
const FRAME_CONN_CLOSE_APP:      u64 = 0x1D;
const FRAME_HANDSHAKE_DONE:      u64 = 0x1E;

// ---- RFC 9000 Section 16: Variable-Length Integer Codec ----

// Returns encoded byte width (1, 2, 4, or 8), or 0 if v exceeds 62 bits.
fn quic_varint_len(v: u64) -> i64 {
    if v <= QUIC_VARINT_1_MAX { return 1; }
    if v <= QUIC_VARINT_2_MAX { return 2; }
    if v <= QUIC_VARINT_4_MAX { return 4; }
    if v <= QUIC_VARINT_MAX   { return 8; }
    return 0;
}

// Encodes a 62-bit unsigned integer into `out` with its 2-bit length prefix.
fn quic_varint_encode(v: u64, out: u8[>..]&) -> bool {
    if v <= QUIC_VARINT_1_MAX {
        out.push(v as u8);
        return true;
    }
    if v <= QUIC_VARINT_2_MAX {
        out.push((0x40 | ((v >> 8) & 0x3F)) as u8);
        out.push((v & 0xFF) as u8);
        return true;
    }
    if v <= QUIC_VARINT_4_MAX {
        out.push((0x80 | ((v >> 24) & 0x3F)) as u8);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
        return true;
    }
    if v <= QUIC_VARINT_MAX {
        out.push((0xC0 | ((v >> 56) & 0x3F)) as u8);
        out.push(((v >> 48) & 0xFF) as u8);
        out.push(((v >> 40) & 0xFF) as u8);
        out.push(((v >> 32) & 0xFF) as u8);
        out.push(((v >> 24) & 0xFF) as u8);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
        return true;
    }
    return false;
}

// Decodes a QUIC varint from `buf` starting at `pos`, advancing `pos` on success.
fn quic_varint_decode(buf: const u8[:], pos: i64&) -> u64, bool {
    if pos < 0 || pos >= buf.len {
        return 0, false;
    }
    let first = buf[pos];
    let prefix = first >> 6;
    let width: i64 = (1 as i64) << prefix;
    if pos + width > buf.len {
        return 0, false;
    }
    var val: u64 = first & 0x3F;
    for i in 1..width {
        val = (val << 8) | buf[pos + i];
    }
    pos += width;
    return val, true;
}

// ---- Connection ID & Seagull Shard-Steered CID Generator ----

struct ConnId {
    len:   u8,
    bytes: u8[20],
}

fn cid_empty() -> ConnId {
    return ConnId { len: 0, bytes: [0; 20] };
}

fn cid_from_slice(s: const u8[:]) -> ConnId, bool {
    if s.len > MAX_CID_LEN {
        return cid_empty(), false;
    }
    var cid = cid_empty();
    cid.len = s.len as u8;
    for i in s.len {
        cid.bytes[i] = s[i];
    }
    return cid, true;
}

fn cid_eq(a: const ConnId&, b: const ConnId&) -> bool {
    if a.len != b.len {
        return false;
    }
    for i in (a.len as i64) {
        if a.bytes[i] != b.bytes[i] {
            return false;
        }
    }
    return true;
}

fn splitmix64(x: u64) -> u64 {
    var z = x + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

// Generates a Connection ID with `shard_id` embedded at `cid_offset` so
// `seagull_udp`'s SO_ATTACH_REUSEPORT_CBPF routes migrated 1-RTT short-header
// packets directly to the owning shard.
fn cid_make_sharded(shard_id: u8, cid_offset: u8, token: u64) -> ConnId {
    let off: u8 = if cid_offset < MAX_CID_LEN { cid_offset } else { MAX_CID_LEN - 1 };
    let cid_len: u8 = if off >= SHARDED_CID_LEN { off + 1 } else { SHARDED_CID_LEN };
    var cid = cid_empty();
    cid.len = cid_len;

    let mix1 = splitmix64(token);
    let mix2 = splitmix64(mix1);

    // Pack all 8 bytes of `token` first into non-`off` slots, then fill
    // remaining slots with deterministic mixed bytes.
    var slot: i64 = 0;
    for i in (cid_len as i64) {
        if i == off {
            cid.bytes[i] = shard_id;
        } else if slot < 8 {
            let shift = (7 - slot) * 8;
            cid.bytes[i] = ((token >> shift) & 0xFF) as u8;
            slot += 1;
        } else if slot < 16 {
            let shift = (15 - slot) * 8;
            cid.bytes[i] = ((mix1 >> shift) & 0xFF) as u8;
            slot += 1;
        } else {
            let shift = (23 - slot) * 8;
            cid.bytes[i] = ((mix2 >> shift) & 0xFF) as u8;
            slot += 1;
        }
    }
    return cid;
}

// Extracts the shard ID embedded at `cid_offset`, matching BPF steering offset.
fn cid_extract_shard(cid: const ConnId&, cid_offset: u8) -> u8, bool {
    if cid_offset >= cid.len {
        return 0, false;
    }
    return cid.bytes[cid_offset], true;
}

// ---- RFC 9000 Section 17: Packet Headers (Long & Short) ----

enum PacketHeader {
    Initial   { version: u32, dcid: ConnId, scid: ConnId, pn_len: u8 },
    ZeroRtt   { version: u32, dcid: ConnId, scid: ConnId, pn_len: u8 },
    Handshake { version: u32, dcid: ConnId, scid: ConnId, pn_len: u8 },
    Retry     { version: u32, dcid: ConnId, scid: ConnId },
    OneRtt    { spin: bool, key_phase: bool, dcid: ConnId, pn_len: u8 },
}

fn header_is_long(first_byte: u8) -> bool {
    return (first_byte & 0x80) != 0;
}

fn header_dcid(hdr: PacketHeader) -> ConnId {
    return match hdr {
        Initial   h => h.dcid,
        ZeroRtt   h => h.dcid,
        Handshake h => h.dcid,
        Retry     h => h.dcid,
        OneRtt    h => h.dcid,
    };
}

fn write_be32(v: u32, out: u8[>..]&) {
    out.push(((v >> 24) & 0xFF) as u8);
    out.push(((v >> 16) & 0xFF) as u8);
    out.push(((v >> 8) & 0xFF) as u8);
    out.push((v & 0xFF) as u8);
}

fn read_be32(buf: const u8[:], pos: i64&) -> u32, bool {
    if pos < 0 || pos + 4 > buf.len {
        return 0, false;
    }
    let v: u32 = ((buf[pos] as u32) << 24)
        | ((buf[pos + 1] as u32) << 16)
        | ((buf[pos + 2] as u32) << 8)
        | buf[pos + 3];
    pos += 4;
    return v, true;
}

fn write_long_common(first_byte: u8, version: u32, dcid: const ConnId&, scid: const ConnId&, out: u8[>..]&) -> bool {
    if dcid.len > MAX_CID_LEN || scid.len > MAX_CID_LEN {
        return false;
    }
    out.push(first_byte);
    write_be32(version, out);
    out.push(dcid.len);
    for i in (dcid.len as i64) {
        out.push(dcid.bytes[i]);
    }
    out.push(scid.len);
    for i in (scid.len as i64) {
        out.push(scid.bytes[i]);
    }
    return true;
}

// Encodes a Long or Short QUIC packet header into `out`.
fn header_encode(hdr: PacketHeader, out: u8[>..]&) -> bool {
    return match hdr {
        Initial h => {
            if h.pn_len < 1 || h.pn_len > 4 { return false; }
            let b0: u8 = 0xC0 | ((h.pn_len - 1) & 0x03);
            write_long_common(b0, h.version, h.dcid, h.scid, out)
        },
        ZeroRtt h => {
            if h.pn_len < 1 || h.pn_len > 4 { return false; }
            let b0: u8 = 0xD0 | ((h.pn_len - 1) & 0x03);
            write_long_common(b0, h.version, h.dcid, h.scid, out)
        },
        Handshake h => {
            if h.pn_len < 1 || h.pn_len > 4 { return false; }
            let b0: u8 = 0xE0 | ((h.pn_len - 1) & 0x03);
            write_long_common(b0, h.version, h.dcid, h.scid, out)
        },
        Retry h => {
            let b0: u8 = 0xF0;
            write_long_common(b0, h.version, h.dcid, h.scid, out)
        },
        OneRtt h => {
            if h.pn_len < 1 || h.pn_len > 4 || h.dcid.len > MAX_CID_LEN { return false; }
            var b0: u8 = 0x40 | ((h.pn_len - 1) & 0x03);
            if h.spin      { b0 |= 0x20; }
            if h.key_phase { b0 |= 0x04; }
            out.push(b0);
            for i in (h.dcid.len as i64) {
                out.push(h.dcid.bytes[i]);
            }
            true
        },
    };
}

// Decodes a Long or Short QUIC packet header from `buf` starting at `pos`.
// `short_dcid_len` is the local CID length used when parsing 1-RTT Short Headers.
fn header_decode(buf: const u8[:], pos: i64&, short_dcid_len: u8) -> PacketHeader, bool {
    let empty_hdr = PacketHeader.OneRtt { spin: false, key_phase: false, dcid: cid_empty(), pn_len: 1 };
    if pos < 0 || pos >= buf.len {
        return empty_hdr, false;
    }
    let start = pos;
    let b0 = buf[pos];
    pos += 1;

    // RFC 9000 Section 17.2/17.3: Fixed Bit (0x40) MUST be 1 for QUIC v1 packets.
    if (b0 & 0x40) == 0 {
        pos = start;
        return empty_hdr, false;
    }

    if (b0 & 0x80) != 0 {
        // Long Header
        let ltype = (b0 >> 4) & 0x03;
        let pn_len: u8 = (b0 & 0x03) + 1;
        let version, vok = read_be32(buf, pos);
        if !vok || pos >= buf.len {
            pos = start;
            return empty_hdr, false;
        }
        let dcid_len = buf[pos];
        pos += 1;
        if dcid_len > MAX_CID_LEN || pos + dcid_len >= buf.len {
            pos = start;
            return empty_hdr, false;
        }
        let dcid, dok = cid_from_slice(buf[pos..pos + dcid_len]);
        if !dok {
            pos = start;
            return empty_hdr, false;
        }
        pos += dcid_len;

        let scid_len = buf[pos];
        pos += 1;
        if scid_len > MAX_CID_LEN || pos + scid_len > buf.len {
            pos = start;
            return empty_hdr, false;
        }
        let scid, sok = cid_from_slice(buf[pos..pos + scid_len]);
        if !sok {
            pos = start;
            return empty_hdr, false;
        }
        pos += scid_len;

        if ltype == 0 {
            return PacketHeader.Initial { version: version, dcid: dcid, scid: scid, pn_len: pn_len }, true;
        }
        if ltype == 1 {
            return PacketHeader.ZeroRtt { version: version, dcid: dcid, scid: scid, pn_len: pn_len }, true;
        }
        if ltype == 2 {
            return PacketHeader.Handshake { version: version, dcid: dcid, scid: scid, pn_len: pn_len }, true;
        }
        return PacketHeader.Retry { version: version, dcid: dcid, scid: scid }, true;
    }

    // Short Header (1-RTT)
    if short_dcid_len > MAX_CID_LEN || pos + short_dcid_len > buf.len {
        pos = start;
        return empty_hdr, false;
    }
    let spin = (b0 & 0x20) != 0;
    let key_phase = (b0 & 0x04) != 0;
    let pn_len: u8 = (b0 & 0x03) + 1;
    let dcid, dok = cid_from_slice(buf[pos..pos + short_dcid_len]);
    if !dok {
        pos = start;
        return empty_hdr, false;
    }
    pos += short_dcid_len;
    return PacketHeader.OneRtt { spin: spin, key_phase: key_phase, dcid: dcid, pn_len: pn_len }, true;
}

// Encodes the low `pn_len` (1..4) bytes of a packet number in big-endian order.
fn pn_encode(pn: u64, pn_len: u8, out: u8[>..]&) -> bool {
    if pn_len < 1 || pn_len > 4 {
        return false;
    }
    var i: i64 = (pn_len as i64) - 1;
    while i >= 0 {
        out.push(((pn >> (i * 8)) & 0xFF) as u8);
        i -= 1;
    }
    return true;
}

// Decodes a `pn_len` (1..4) byte truncated packet number.
fn pn_decode(buf: const u8[:], pos: i64&, pn_len: u8) -> u64, bool {
    if pn_len < 1 || pn_len > 4 || pos < 0 || pos + pn_len > buf.len {
        return 0, false;
    }
    var pn: u64 = 0;
    for i in (pn_len as i64) {
        pn = (pn << 8) | buf[pos + i];
    }
    pos += pn_len;
    return pn, true;
}

// ---- RFC 9000 Section 19: Variable-Mode QuicFrame.. Enum & Codec ----

enum QuicFrame {
    Padding         { count: u32 },
    Ping,
    Ack             { largest_acked: u64, ack_delay: u64, first_range: u64, ecn_present: bool, ect0: u64, ect1: u64, ce: u64 },
    Crypto          { offset: u64, data: u8[] },
    Stream          { stream_id: u64, offset: u64, fin: bool, data: u8[] },
    MaxData         { limit: u64 },
    MaxStreamData   { stream_id: u64, limit: u64 },
    ConnectionClose { is_app: bool, error_code: u64, frame_type: u64, reason: u8[] },
    HandshakeDone,
}

// Encodes one variable-mode `QuicFrame..` onto the bump-stack byte buffer `out`.
fn frame_encode(f: const QuicFrame..&, out: u8[>..]&) -> bool {
    return match f {
        Padding &p => {
            if p.count == 0 { return false; }
            for _ in (p.count as i64) {
                out.push(0x00);
            }
            true
        },
        Ping => {
            out.push(0x01);
            true
        },
        Ack &a => {
            out.push(if a.ecn_present { 0x03 } else { 0x02 });
            if !quic_varint_encode(a.largest_acked, out) { return false; }
            if !quic_varint_encode(a.ack_delay, out)     { return false; }
            if !quic_varint_encode(0, out)               { return false; } // ack_range_count = 0
            if !quic_varint_encode(a.first_range, out)   { return false; }
            if a.ecn_present {
                if !quic_varint_encode(a.ect0, out)      { return false; }
                if !quic_varint_encode(a.ect1, out)      { return false; }
                if !quic_varint_encode(a.ce, out)        { return false; }
            }
            true
        },
        Crypto &c => {
            out.push(0x06);
            if !quic_varint_encode(c.offset, out)             { return false; }
            if !quic_varint_encode(c.data.len as u64, out)    { return false; }
            out.append(c.data);
            true
        },
        Stream &s => {
            // Always set LEN bit (0x02) so multiple frames batch cleanly in one packet.
            var ft: u8 = 0x08 | 0x02;
            if s.offset > 0 { ft |= 0x04; }
            if s.fin        { ft |= 0x01; }
            out.push(ft);
            if !quic_varint_encode(s.stream_id, out)          { return false; }
            if s.offset > 0 {
                if !quic_varint_encode(s.offset, out)         { return false; }
            }
            if !quic_varint_encode(s.data.len as u64, out)    { return false; }
            out.append(s.data);
            true
        },
        MaxData &m => {
            out.push(0x10);
            quic_varint_encode(m.limit, out)
        },
        MaxStreamData &m => {
            out.push(0x11);
            if !quic_varint_encode(m.stream_id, out) { return false; }
            quic_varint_encode(m.limit, out)
        },
        ConnectionClose &c => {
            out.push(if c.is_app { 0x1D } else { 0x1C });
            if !quic_varint_encode(c.error_code, out)         { return false; }
            if !c.is_app {
                if !quic_varint_encode(c.frame_type, out)     { return false; }
            }
            if !quic_varint_encode(c.reason.len as u64, out)  { return false; }
            out.append(c.reason);
            true
        },
        HandshakeDone => {
            out.push(0x1E);
            true
        },
    };
}

// Decodes one variable-mode `QuicFrame..` from `buf` at `pos`.
// Consecutive PADDING (0x00) bytes are coalesced into a single `QuicFrame.Padding`.
fn frame_decode(buf: const u8[:], pos: i64&) -> QuicFrame.., bool {
    if pos < 0 || pos >= buf.len {
        return QuicFrame.Ping, false;
    }
    let start = pos;
    let ft, fok = quic_varint_decode(buf, pos);
    if !fok {
        pos = start;
        return QuicFrame.Ping, false;
    }

    if ft == FRAME_PADDING {
        var count: u32 = 1;
        while pos < buf.len && buf[pos] == 0x00 {
            pos += 1;
            count += 1;
        }
        return QuicFrame.Padding { count: count }, true;
    }

    if ft == FRAME_PING {
        return QuicFrame.Ping, true;
    }

    if ft == FRAME_ACK || ft == FRAME_ACK_ECN {
        let largest_acked, ok1 = quic_varint_decode(buf, pos);
        if !ok1 { pos = start; return QuicFrame.Ping, false; }
        let ack_delay, ok2 = quic_varint_decode(buf, pos);
        if !ok2 { pos = start; return QuicFrame.Ping, false; }
        let range_count, ok3 = quic_varint_decode(buf, pos);
        if !ok3 { pos = start; return QuicFrame.Ping, false; }
        let first_range, ok4 = quic_varint_decode(buf, pos);
        if !ok4 { pos = start; return QuicFrame.Ping, false; }

        // Skip any additional ACK range (gap, ack_range_length) pairs.
        var r: u64 = 0;
        while r < range_count {
            let _, gok = quic_varint_decode(buf, pos);
            if !gok { pos = start; return QuicFrame.Ping, false; }
            let _, rok = quic_varint_decode(buf, pos);
            if !rok { pos = start; return QuicFrame.Ping, false; }
            r += 1;
        }

        if ft == FRAME_ACK_ECN {
            let ect0, eok1 = quic_varint_decode(buf, pos);
            if !eok1 { pos = start; return QuicFrame.Ping, false; }
            let ect1, eok2 = quic_varint_decode(buf, pos);
            if !eok2 { pos = start; return QuicFrame.Ping, false; }
            let ce, eok3 = quic_varint_decode(buf, pos);
            if !eok3 { pos = start; return QuicFrame.Ping, false; }
            return QuicFrame.Ack {
                largest_acked: largest_acked,
                ack_delay:     ack_delay,
                first_range:   first_range,
                ecn_present:   true,
                ect0:          ect0,
                ect1:          ect1,
                ce:            ce,
            }, true;
        }

        return QuicFrame.Ack {
            largest_acked: largest_acked,
            ack_delay:     ack_delay,
            first_range:   first_range,
            ecn_present:   false,
            ect0:          0,
            ect1:          0,
            ce:            0,
        }, true;
    }

    if ft == FRAME_CRYPTO {
        let offset, ok1 = quic_varint_decode(buf, pos);
        if !ok1 { pos = start; return QuicFrame.Ping, false; }
        let dlen, ok2 = quic_varint_decode(buf, pos);
        if !ok2 || dlen > ((buf.len - pos) as u64) {
            pos = start;
            return QuicFrame.Ping, false;
        }
        let end = pos + (dlen as i64);
        let data_slice = buf[pos..end];
        pos = end;
        return QuicFrame.Crypto { offset: offset, data: data_slice }, true;
    }

    if ft >= FRAME_STREAM_BASE && ft <= FRAME_STREAM_MAX {
        let has_off = (ft & 0x04) != 0;
        let has_len = (ft & 0x02) != 0;
        let fin     = (ft & 0x01) != 0;

        let stream_id, ok1 = quic_varint_decode(buf, pos);
        if !ok1 { pos = start; return QuicFrame.Ping, false; }

        var offset: u64 = 0;
        if has_off {
            let off, ok2 = quic_varint_decode(buf, pos);
            if !ok2 { pos = start; return QuicFrame.Ping, false; }
            offset = off;
        }

        var dlen: u64 = (buf.len - pos) as u64;
        if has_len {
            let l, ok3 = quic_varint_decode(buf, pos);
            if !ok3 || l > ((buf.len - pos) as u64) {
                pos = start;
                return QuicFrame.Ping, false;
            }
            dlen = l;
        }

        let end = pos + (dlen as i64);
        let data_slice = buf[pos..end];
        pos = end;
        return QuicFrame.Stream {
            stream_id: stream_id,
            offset:    offset,
            fin:       fin,
            data:      data_slice,
        }, true;
    }

    if ft == FRAME_MAX_DATA {
        let limit, ok = quic_varint_decode(buf, pos);
        if !ok { pos = start; return QuicFrame.Ping, false; }
        return QuicFrame.MaxData { limit: limit }, true;
    }

    if ft == FRAME_MAX_STREAM_DATA {
        let stream_id, ok1 = quic_varint_decode(buf, pos);
        if !ok1 { pos = start; return QuicFrame.Ping, false; }
        let limit, ok2 = quic_varint_decode(buf, pos);
        if !ok2 { pos = start; return QuicFrame.Ping, false; }
        return QuicFrame.MaxStreamData { stream_id: stream_id, limit: limit }, true;
    }

    if ft == FRAME_CONN_CLOSE_TRANS || ft == FRAME_CONN_CLOSE_APP {
        let is_app = ft == FRAME_CONN_CLOSE_APP;
        let error_code, ok1 = quic_varint_decode(buf, pos);
        if !ok1 { pos = start; return QuicFrame.Ping, false; }
        var frame_type: u64 = 0;
        if !is_app {
            let cft, ok2 = quic_varint_decode(buf, pos);
            if !ok2 { pos = start; return QuicFrame.Ping, false; }
            frame_type = cft;
        }
        let rlen, ok3 = quic_varint_decode(buf, pos);
        if !ok3 || rlen > ((buf.len - pos) as u64) {
            pos = start;
            return QuicFrame.Ping, false;
        }
        let end = pos + (rlen as i64);
        let reason_slice = buf[pos..end];
        pos = end;
        return QuicFrame.ConnectionClose {
            is_app:     is_app,
            error_code: error_code,
            frame_type: frame_type,
            reason:     reason_slice,
        }, true;
    }

    if ft == FRAME_HANDSHAKE_DONE {
        return QuicFrame.HandshakeDone, true;
    }

    pos = start;
    return QuicFrame.Ping, false;
}

// Encodes a packed batch of variable-mode `QuicFrame..` into `out`.
fn frames_encode_batch(frames: const QuicFrame..[:], out: u8[>..]&) -> bool {
    for f in frames {
        if !frame_encode(f, out) {
            return false;
        }
    }
    return true;
}

// Decodes all frames in `buf` into a packed variable-mode `QuicFrame..[>..]`.
fn frames_decode_batch(buf: const u8[:], out: QuicFrame..[>..]&) -> bool {
    var pos: i64 = 0;
    while pos < buf.len {
        let f, ok = frame_decode(buf, pos);
        if !ok {
            return false;
        }
        out.push(copy(f));
    }
    return true;
}
