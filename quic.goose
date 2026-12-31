namespace seagull_quic;
import seagull;
import udp;
import quic.wire;
import quic.recovery;
import quic.transport;

// L4 QUIC transport package layered on seagull core + seagull_udp.
const INITIAL_MTU: u16 = seagull_udp::DEFAULT_MTU;
