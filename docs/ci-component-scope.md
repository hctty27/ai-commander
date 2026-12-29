# CI scope and Windows performance proof

The Windows benchmark is isolated under `.github/actions/windows-read-benchmark/`.
Edits to that action or its Windows-only benchmark fixtures select Windows
CI and a Windows-only component package rehearsal. Shared Agent code may
select both Agent platforms without rehearsing unrelated Cloud/dashboard
browser builds. Shared protocol, publisher and unrecognized workflow changes
remain conservatively broad when the component release workflow is triggered.

Every Windows package rehearsal or formal release runs the paired native
ordinary-account benchmark against the nearest strictly earlier published
stable Windows component release. The publisher-signed manifest, archive and
Agent/tray/boot-helper pins are independently verified; the exact candidate
binary is built and packaged in the same job. Raw samples, P50/P95 and memory
are retained as an artifact. Native upgrade, authorization, shared relay and
signature tests remain mandatory. GitHub's final CI result, main and formal
tag checks are not replaced by a timing benchmark.
