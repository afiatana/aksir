# Security policy

Aksir is an experimental compiler. Report security concerns privately to
the maintainer as described in CONTRIBUTING.md. Include the commit, target,
minimal synthetic graph and expected behavior. Keep production data, keys
and access tokens out of reports.

Generated services require a trusted deployment boundary, HTTPS, access
policies and host-level protection. Declare auth explicitly. Validate the
generated contract with the intended client. Use only trusted fn modules
and port destinations. Capabilities and CPU budgets are static checks.

See docs/private-mode.md for local identity isolation and plugins/guard/README.md
for release integrity checks and scanner limitations. Simulated control
loops have no safety certification or device control.
