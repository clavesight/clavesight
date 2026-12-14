package main

import (
	"fmt"
	"github.com/clavesight/clavesight/host/hostscan"
	"os"

	"github.com/clavesight/clavesight/listener"
	"github.com/clavesight/clavesight/policy"
	"github.com/clavesight/clavesight/results"
	"github.com/clavesight/clavesight/scanner"
	"github.com/clavesight/clavesight/wording"
)

// checkPolicyUse is "clavesight -policy my.json -check-policy results.jsonl":
// it classifies the newest saved result of every server, client and host
// with the policy again, and lists the rules of the policy file that
// decided nothing. Such a rule is often a misspelt name, or one for
// something the environment does not use; it can also be a rule for
// something the results simply do not show, so the list is a prompt to look,
// not a list of mistakes.
func checkPolicyUse(path, site string, pol *policy.Policy) error {
	records, warnings, err := results.Read(path)
	for _, warning := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", warning)
	}
	if err != nil {
		return err
	}
	if site != "" {
		records = results.BySite(records, site)
	}
	servers, clients, hosts, _ := results.Latest(records)
	if len(servers)+len(clients)+len(hosts) == 0 {
		return fmt.Errorf("%s has no results in it", path)
	}

	pol.TrackUse()
	for _, record := range servers {
		scanner.Judge(record.Server, pol)
	}
	for _, record := range clients {
		listener.Judge(record.Client, pol)
	}
	for _, record := range hosts {
		hostscan.AssessSaved(record.Host)
		record.Host.Verdicts = pol.JudgeHost(record.Host)
	}

	fmt.Printf("Policy %s, checked against the newest results in %s (%s, %s, %s).\n",
		pol.Source, path, wording.Count(len(servers), "server"), wording.Count(len(clients), "client"), wording.Count(len(hosts), "host"))
	unused := pol.UnusedRules()
	if len(unused) == 0 {
		fmt.Println("Every rule in the policy file decided something.")
		return nil
	}
	fmt.Printf("%s in the policy file decided nothing:\n", wording.Count(len(unused), "rule"))
	for _, rule := range unused {
		fmt.Println("  " + rule)
	}
	fmt.Println("A rule decides nothing when no result uses that name (a misspelling, or something not in use in these\n" +
		"results), or when a more specific rule always takes its place.")
	return nil
}
