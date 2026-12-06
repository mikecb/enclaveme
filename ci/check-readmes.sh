#!/bin/sh
# Every README carries the experiment notice directly under its title.
notice='**EXPERIMENT. This project is an experiment. It has not been audited or reviewed. Do not use it to protect anything that matters.**'
status=0
for readme in README.md crates/*/README.md; do
    if [ "$(sed -n 3p "$readme")" != "$notice" ]; then
        echo "$readme: the experiment notice is missing from line 3" >&2
        status=1
    fi
done
for crate in crates/*/; do
    if [ ! -f "$crate/README.md" ]; then
        echo "$crate: no README.md" >&2
        status=1
    fi
done
exit $status
