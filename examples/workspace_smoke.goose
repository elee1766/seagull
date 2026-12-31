// Verifies multi-package workspace wiring across seagull core and its L4/disk packages.
import seagull from "..";
import seagull.tcp;
import seagull.udp;
import seagull.quic;
import seagull.disk;

fn main() {
    let a: seagull::Addr.. = seagull::Addr.V4 { ip: [127, 0, 0, 1], port: 8080 };
    let _ = a;
    assert(seagull::VERSION_MINOR == 1);
    assert(seagull_tcp::DEFAULT_BACKLOG == 4096);
    assert(seagull_udp::DEFAULT_MTU == 1200);
    assert(seagull_quic::INITIAL_MTU == 1200);
    assert(seagull_disk::DMA_ALIGN == 4096);
    print("seagull workspace ok");
}
