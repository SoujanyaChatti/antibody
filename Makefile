# make demo needs Python 3.11 or later and a Virtax cluster: VIRTAX_API and VIRTAX_API_KEY. For a cluster of another release,
# name the client that goes with it: make demo VIRTAX=0.1.30
PYTHON ?= python3
VIRTAX ?= 0.1.28

demo: .venv/virtax-$(VIRTAX)
	.venv/bin/python demo.py $(DEMO)

# Trace with no gdb in the machine. Needs a cluster whose virtax-vmm has Antibody's patch (see vmm.yml), and gdb here.
demo-outside: .venv/virtax-$(VIRTAX)
	.venv/bin/python demo.py --outside $(DEMO)

.venv/virtax-$(VIRTAX):
	$(PYTHON) -c 'import sys; sys.exit(sys.version_info < (3, 11) and "Python 3.11 or later is needed")'
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -q "virtax==$(VIRTAX)"
	touch $@

# What runs without a cluster. The checks with gdb need x86-64 Linux; elsewhere they say that they are not tested.
test:
	ulimit -n 8192; for each in antibody points trace immunise cleanse; do $(PYTHON) test_$$each.py || exit 1; done

.PHONY: demo demo-outside test
