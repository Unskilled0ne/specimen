# Built inside a container by tests/conftest.py; never committed as binaries.
all: beacon.x86_64 beacon.arm beacon.mips
beacon.x86_64: beacon.c
	gcc -static -O1 -s -o $@ $<
beacon.arm: beacon.c
	arm-linux-gnueabi-gcc -static -O1 -s -o $@ $<
beacon.mips: beacon.c
	mips-linux-gnu-gcc -static -O1 -s -o $@ $<
