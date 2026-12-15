// Package subject defines what a subject is, and the small interfaces a
// subject uses to take part in a report without knowing how it is drawn
// or judged.
//
// # Why
//
// clavesight checks many different things: each network protocol it can
// scan (PPTP, SSH, IKE ...) and each part of a machine's host report (VPN
// settings, Java, SSH servers ...). Each such thing is a subject. Before
// subjects, a new check was spread over the packages that read it, the
// report types, the policy, the text/Markdown/HTML writer, the CBOM
// builder and the readiness report: every one of them had to know every
// subject. The change was always the same six or so edits in different
// places.
//
// With a subject, everything about one check is in one package under this
// folder: reading it, judging it, drawing it, its CBOM components and its
// part of the readiness answer. The shared packages (`policy`, `output`,
// `cbom`, `estate`, `hostscan`, `scanner`) loop over the list of subjects
// (package `list`) and name none of them. A new check is a new package and
// one line in that list.
//
// # What stays where
//
//   - The report types (`internal/data/report/...`) stay a stable core that
//     every package may import, so a results file keeps its shape. A
//     subject fills in and reads its own part of them.
//   - The layout rules (headings, tables, the order of sections) stay in
//     `output`, and the CBOM's graph in `cbom`. A subject asks for a table
//     (Drawing) or a protocol component (CBOM) and never sees whether the
//     result becomes text, Markdown, HTML or CycloneDX.
//   - The policy's rules stay in the policy (Classifier). A subject asks
//     "how does the policy judge this algorithm?" and records the verdict
//     (Findings).
//
// # The two kinds of subject
//
// A Server subject is part of a network scan of a server (Server). A Host
// subject is one section of the machine's host report (Host). They share
// the small interfaces below and are otherwise separate, because the
// reports they work on are.
//
// This package imports only the report types, so a subject package that
// imports it can be imported by `policy`, `output` and the others in turn
// without a cycle: the dependencies run subject package -> subject ->
// report types, and shared package -> list -> subject package.
package subject
