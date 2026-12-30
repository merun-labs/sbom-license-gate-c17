CC ?= gcc
CFLAGS = -O2 -std=c17 -Wall -Wextra -Werror -ffp-contract=off

all: bench_sbom

bench_sbom: src/sbom_gate_tu.c src/bench_sbom.c
	$(CC) $(CFLAGS) -c src/sbom_gate_tu.c -o tu.o
	$(CC) $(CFLAGS) src/bench_sbom.c tu.o -lm -o bench_sbom

test: bench_sbom
	python3 verify_sbom_z3.py
	./bench_sbom

clean:
	rm -f tu.o bench_sbom
