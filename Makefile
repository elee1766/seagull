GOOSE ?= $(shell if [ -x "$(HOME)/.local/share/mise/installs/github-aardappel-goose/2026.8/goose" ]; then echo "$(HOME)/.local/share/mise/installs/github-aardappel-goose/2026.8/goose"; elif [ -x /home/a/repo/github.com/aardappel/goose/build/goose ]; then echo /home/a/repo/github.com/aardappel/goose/build/goose; else command -v goose 2>/dev/null || echo "$(HOME)/.local/share/mise/installs/github-aardappel-goose/latest/goose"; fi)
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -Iinclude

.PHONY: check check-workspace build-c build-goose build-all test-c test-sandbox test-host test clean

check: check-workspace

check-workspace:
	$(GOOSE) check seagull.goose
	$(GOOSE) check tcp.goose
	$(GOOSE) check udp.goose
	$(GOOSE) check disk.goose
	$(GOOSE) check examples/workspace_smoke.goose

build-c:
	$(CC) $(CFLAGS) src/sg_smp.c test/c_smp_test.c -lpthread -o test/c_smp_test
	$(CC) $(CFLAGS) src/sg_uring.c src/sg_backend_common.c src/sg_backend_epoll.c src/sg_backend_aio.c src/sg_net.c src/sg_sys.c test/c_uring_test.c -lpthread -o test/c_uring_test

build-goose:
	$(GOOSE) build test/test_smp_metrics.goose
	$(GOOSE) build test/test_reactor.goose
	$(GOOSE) build test/test_shards.goose
	$(GOOSE) build test/test_mt_reactor.goose
	$(GOOSE) build test/test_tcp.goose
	$(GOOSE) build test/test_udp.goose
	$(GOOSE) build test/test_disk.goose
	$(GOOSE) build test/test_runtime_stress.goose
	$(GOOSE) build examples/tcp_echo.goose
	$(GOOSE) build examples/tcp_echo_mt.goose
	$(GOOSE) build examples/udp_quic_echo.goose
	$(GOOSE) build examples/static_splice.goose
	$(GOOSE) build examples/disk_bench.goose

build-all: check build-c build-goose

test-sandbox: build-all
	./test/c_smp_test
	SEAGULL_BACKEND=epoll ./test/c_uring_test
	SEAGULL_BACKEND=linux-aio ./test/c_uring_test
	$(GOOSE) run test/test_timer.goose
	$(GOOSE) run test/test_sched_sync.goose
	./test/test_smp_metrics
	$(GOOSE) run examples/workspace_smoke.goose
	SEAGULL_BACKEND=epoll ./test/test_reactor
	SEAGULL_BACKEND=epoll ./test/test_shards
	SEAGULL_BACKEND=epoll ./test/test_mt_reactor
	SEAGULL_BACKEND=epoll ./test/test_tcp
	SEAGULL_BACKEND=epoll ./test/test_udp
	SEAGULL_BACKEND=epoll ./test/test_disk
	SEAGULL_BACKEND=epoll ./test/test_runtime_stress
	SEAGULL_BACKEND=linux-aio ./test/test_reactor
	SEAGULL_BACKEND=linux-aio ./test/test_shards
	SEAGULL_BACKEND=linux-aio ./test/test_mt_reactor
	SEAGULL_BACKEND=linux-aio ./test/test_tcp
	SEAGULL_BACKEND=linux-aio ./test/test_udp
	SEAGULL_BACKEND=linux-aio ./test/test_disk
	SEAGULL_BACKEND=linux-aio ./test/test_runtime_stress

test-host:
	SEAGULL_BACKEND=io_uring ./test/c_uring_test
	SEAGULL_BACKEND=io_uring ./test/test_reactor
	SEAGULL_BACKEND=io_uring ./test/test_shards
	SEAGULL_BACKEND=io_uring ./test/test_mt_reactor
	SEAGULL_BACKEND=io_uring ./test/test_tcp
	SEAGULL_BACKEND=io_uring ./test/test_udp
	SEAGULL_BACKEND=io_uring ./test/test_disk
	SEAGULL_BACKEND=io_uring ./test/test_runtime_stress
	SEAGULL_BACKEND=io_uring ./examples/tcp_echo --self-test
	SEAGULL_BACKEND=io_uring ./examples/static_splice --self-test
	SEAGULL_BACKEND=io_uring ./examples/disk_bench

test: test-sandbox test-host

clean:
	rm -f examples/workspace_smoke examples/tcp_echo examples/tcp_echo_mt examples/udp_quic_echo examples/static_splice examples/disk_bench \
	      test/c_uring_test test/c_smp_test \
	      test/test_smp_metrics test/test_reactor test/test_shards test/test_mt_reactor \
	      test/test_tcp test/test_udp \
	      test/test_disk test/test_runtime_stress
