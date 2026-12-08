SHELL := /bin/bash
ROOT := $(abspath ../..)
PYTHON ?= python3
SSHX ?= $(OUT)/bin/sshx
HELPER ?= $(OUT)/bin/sshx-prompt-zenity
OUT ?= $(ROOT)/dist/smoke
PACKAGE_FLAGS ?=
export SSHX HELPER
.PHONY: help bootstrap runtime runtime-stop package deploy build run gui headless clean check
help:
	@echo 'bootstrap (Mac dependencies), runtime (dedicated Colima), package, deploy, build (native), run, gui, headless, clean, runtime-stop, check'
bootstrap:
	./bootstrap.sh
runtime:
	./runtime.sh start
runtime-stop:
	./runtime.sh stop
package:
	$(PYTHON) package.py --out "$(OUT)" $(PACKAGE_FLAGS)
deploy:
	$(PYTHON) package.py --out "$(OUT)" $(PACKAGE_FLAGS) --deploy
build:
	mkdir -p "$(OUT)/bin"
	cd "$(ROOT)" && CGO_ENABLED=0 go build -trimpath -o "$(OUT)/bin/sshx" ./cmd/sshx
	cd "$(ROOT)" && CGO_ENABLED=0 go build -trimpath -o "$(OUT)/bin/sshx-prompt-zenity" ./cmd/sshx-prompt-zenity
run:
	$(PYTHON) smoke.py run
gui:
	$(PYTHON) smoke.py run --gui
headless:
	$(PYTHON) smoke.py probe-headless
clean:
	$(PYTHON) smoke.py clean
check:
	$(PYTHON) -m unittest discover -s . -p 'test_*.py' -v
