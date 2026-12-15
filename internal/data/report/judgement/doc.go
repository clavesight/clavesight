// Package judgement holds what the policy says about a report: a verdict
// on each item it judged, and the summary lists made from them. It is kept
// apart from the facts the scanners record, so a report can be judged
// again, by another policy, without being changed.
//
// A verdict names the item it is about by a part and an item:
//
//   - the part is a fixed short name for the list the item is in, such as
//     "tls13_group" or "cipher_suite"; each report package defines its own
//     (tlsreport.PartTLS13Group and so on);
//   - the item is the item's own identity in the facts: an algorithm's
//     name, a certificate's SHA-256 fingerprint, a file's path.
//
// The part and item together must decide the verdict: anything else the
// policy looks at (a certificate's role, which proposal an algorithm is
// in) is in the part or the item. The writers find a verdict with Of, using
// the same part and item.
package judgement
