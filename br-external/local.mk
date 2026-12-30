# The kernel is taken from a git checkout whose signed tag was verified by scripts/build.sh.
LINUX_OVERRIDE_SRCDIR = $(VAULTOS_KERNEL_SRC)
# llama.cpp from a checkout of a pinned commit (newer than Buildroot's b10702; see docs/decisions.md).
LLAMA_CPP_OVERRIDE_SRCDIR = $(VAULTOS_LLAMA_SRC)
