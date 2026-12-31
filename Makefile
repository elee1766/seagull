GOOSE ?= $(shell if [ -x /home/a/repo/github.com/aardappel/goose/build/goose ]; then echo /home/a/repo/github.com/aardappel/goose/build/goose; else command -v goose 2>/dev/null || echo "$(HOME)/.local/share/mise/installs/github-aardappel-goose/latest/goose"; fi)
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -Ipackages/seagull/include

.PHONY: check check-workspace build-c build-goose build-all test-c test-sandbox test-host test clean

check: check-workspace

check-workspace:
	$(GOOSE) check packages/seagull/seagull.goose
	$(GOOSE) check packages/seagull_tcp/seagull_tcp.goose
	$(GOOSE) check packages/seagull_udp/seagull_udp.goose
	$(GOOSE) check packages/seagull_quic/seagull_quic.goose
	$(GOOSE) check packages/seagull_disk/seagull_disk.goose
	$(GOOSE) check examples/workspace_smoke.goose

build-c:
	$(CC) $(CFLAGS) packages/seagull/src/sg_smp.c packages/seagull/test/c_smp_test.c -lpthread -o packages/seagull/test/c_smp_test
	$(CC) $(CFLAGS) packages/seagull/src/sg_uring.c packages/seagull/src/sg_net.c packages/seagull/src/sg_sys.c packages/seagull/test/c_uring_test.c -lpthread -o packages/seagull/test/c_uring_test

build-goose:
	$(GOOSE) build packages/seagull/test/test_smp_metrics.goose
	$(GOOSE) build packages/seagull/test/test_reactor.goose
	$(GOOSE) build packages/seagull/test/test_shards.goose
	$(GOOSE) build packages/seagull_tcp/test/test_tcp.goose
	$(GOOSE) build packages/seagull_udp/test/test_udp.goose
	$(GOOSE) build packages/seagull_quic/test/test_quic_transport.goose
	$(GOOSE) build packages/seagull_disk/test/test_disk.goose
	$(GOOSE) build examples/tcp_echo.goose
	$(GOOSE) build examples/udp_quic_echo.goose
	$(GOOSE) build examples/static_splice.goose
	$(GOOSE) build examples/disk_bench.goose

build-all: check build-c build-goose

test-sandbox: build-all
	./packages/seagull/test/c_smp_test
	$(GOOSE) run packages/seagull/test/test_timer.goose
	$(GOOSE) run packages/seagull/test/test_sched_sync.goose
	./packages/seagull/test/test_smp_metrics
	$(GOOSE) run packages/seagull_quic/test/test_quic_wire.goose
	$(GOOSE) run examples/workspace_smoke.goose

test-host:
	./packages/seagull/test/c_uring_test
	./packages/seagull/test/test_reactor
	./packages/seagull/test/test_shards
	./packages/seagull_tcp/test/test_tcp
	./packages/seagull_udp/test/test_udp
	./packages/seagull_quic/test/test_quic_transport
	./packages/seagull_disk/test/test_disk
	./examples/tcp_echo --self-test
	./examples/static_splice --self-test
	./examples/disk_bench

test: test-sandbox test-host

clean:
	rm -f examples/workspace_smoke examples/tcp_echo examples/udp_quic_echo examples/static_splice examples/disk_bench \
	      packages/seagull/test/c_uring_test packages/seagull/test/c_smp_test \
	      packages/seagull/test/test_smp_metrics packages/seagull/test/test_reactor packages/seagull/test/test_shards \
	      packages/seagull_tcp/test/test_tcp packages/seagull_udp/test/test_udp \
	      packages/seagull_quic/test/test_quic_transport packages/seagull_quic/test/test_quic_wire \
	      packages/seagull_disk/test/test_disk
