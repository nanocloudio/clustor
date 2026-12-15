# Sample files

`wal.store` is a WAL store marker (16 bytes), and the only file here. It
exists so `fluxor ci` and `fluxor publish` can check the CLI applet's
graphs: a graph's `type: file` param names an example file, and the check
refuses one that is not there. No verb reads it.

The store that `scripts/cli-e2e.sh` runs the verbs over is a test
fixture, `tests/fixtures/store/`.
