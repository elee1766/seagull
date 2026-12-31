namespace seagull_quic;
import seagull     from "../seagull";
import seagull_udp from "../seagull_udp";
import wire;
import recovery;
import transport;

// L4 QUIC transport package layered on seagull core + seagull_udp.
const INITIAL_MTU: u16 = seagull_udp::DEFAULT_MTU;
