# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape: builds saysno into a
# throwaway directory and puts it first on PATH. Everything the demo reads is
# under testdata/, so nothing leaves the machine.
# Build output goes to build.log: on a cold module cache "go: downloading"
# lines would scroll the SETUP_OK marker out of what the tape waits on.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/saysno-demo.XXXXXX")
go build -o "$demo_dir/saysno" . >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; return 1; }
export PATH="$demo_dir:$PATH"
cd testdata || return 1
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
demo_cleanup() { cd .. && rm -rf "$demo_dir"; }
