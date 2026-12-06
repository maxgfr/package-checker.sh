# Extended scanner fixtures

Small synthetic manifests referencing public packages. They exercise external
inventory extraction for ConanCenter, Hackage and CRAN, plus a package with
license metadata. No dependency installation or build script is required.
These are intentionally outside the offline comparison corpus in
`test-fixtures/`: the extra ecosystems require the opt-in live provider.
