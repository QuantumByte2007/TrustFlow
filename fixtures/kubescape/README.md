# Kubescape fixtures

`synthetic-report-v2.json` is **synthetic**: written by hand to the PostureReport v2 schema
(kubescape/opa-utils reporthandling/v2, commit dccce26) to test the adapter's mapping. Replace it with a
real `kubescape scan --format json --format-version v2` output from the kind test bench as soon as one exists,
and keep both: the synthetic file pins the mapping, the real one pins the format.

`declarations.yaml` declares the crown jewels for the demo namespace (what `ctem.yaml` will do later).
