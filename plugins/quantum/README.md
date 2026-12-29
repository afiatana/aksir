# Local quantum circuit experiments

Install from this directory with Python 3.10+ via `python -m pip install .`.
Run `aksir-quantum --help` or use `python aksir_quantum.py --help` without installation.
This optional tool is independent of the compiler. To run its tests, use
`python -m unittest discover -v` here.

Run from the checkout with Python 3.10 or newer.

~~~sh
aksir-quantum examples/bell.json --json
aksir-quantum examples/bell.json --qasm
~~~

A JSON object holds **qubits** (1 through 12) and **gates** (up to 120
ordered instructions). Each instruction contains an uppercase gate name
and zero-based qubit indices. H, X and Z take one index. CX takes a
control then a different target. Files are UTF-8 and at most 64 KiB.

Every run starts in the all-zero state. Qubit 0 is the rightmost bit.
The Bell example returns 00 and 11 with probability 0.5 each. Gates use
signed integer numerators and a shared normalization factor. Reported
probabilities use floating point and omit zero outcomes. The state buffer
is at most 32 KiB, excluding Python and JSON overhead.

The OpenQASM 3 text includes a final measurement into register c.
There is no device connection, noise model, error correction, transpiler
or hardware validation. This experimental command is separate from .aks
code generation and does not transmit circuits.
