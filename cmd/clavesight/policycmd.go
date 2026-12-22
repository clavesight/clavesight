package main

// "clavesight policy": the built-in security policy, and which rules of
// another one are used.

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/clavesight/clavesight/internal/data/results"
	"github.com/clavesight/clavesight/internal/judge/policy"
	"github.com/clavesight/clavesight/internal/util/wording"
)

// policyCommand makes "clavesight policy" and the commands under it.
func policyCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "policy",
		Short: "Print or check a security policy",
		// Without this, Cobra answers a misspelt command with help and
		// exit code 0.
		RunE: func(command *cobra.Command, args []string) error {
			if len(args) > 0 {
				return fmt.Errorf("policy has no command %q: use write or check", args[0])
			}
			return command.Help()
		},
	}
	command.AddCommand(policyWriteCommand(), policyCheckCommand())
	return command
}

// policyWriteCommand makes "clavesight policy write".
func policyWriteCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "write [standard|strict]",
		Short:   "Print a built-in policy, as a start for your own",
		Long:    "Print a built-in policy, as a start for your own: standard, unless you name\nstrict, which is a short list of changes to standard.",
		Example: "  clavesight policy write > my-policy.json\n  clavesight policy write strict",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 || len(args) == 1 && !policy.IsBuiltIn(args[0]) {
				return fmt.Errorf("policy write takes the name of a built-in policy: %s; send its output to a file with >", strings.Join(policy.BuiltInNames, " or "))
			}
			return nil
		},
		RunE: func(_ *cobra.Command, args []string) error {
			name := policy.Standard
			if len(args) == 1 {
				name = args[0]
			}
			if _, err := os.Stdout.Write(policy.BuiltInJSON(name)); err != nil {
				return failure{err}
			}
			return nil
		},
	}
}

// policyCheckCommand makes "clavesight policy check".
func policyCheckCommand() *cobra.Command {
	var site string
	command := &cobra.Command{
		Use:     "check POLICY FILE",
		Short:   "List the rules of a policy that decided nothing",
		Long:    "Judge the newest results in a results file with a policy file again, and list\nthe rules in it that decided nothing, such as misspelt names.",
		Example: "  clavesight policy check my-policy.json clavesight.jsonl",
		Args:    exactArguments(2, "give the policy file, then the results file to check it against"),
	}
	command.RunE = func(_ *cobra.Command, args []string) error {
		options := printOptions{policyFile: args[0]}
		securityPolicy, err := options.loadPolicy()
		if err != nil {
			return err
		}
		if err := checkPolicyUse(args[1], site, securityPolicy); err != nil {
			return failure{err}
		}
		return nil
	}
	newFlags(command).StringVar(&site, "site", "", "check against the network of this `NAME` only")
	return command
}

// checkPolicyUse is "clavesight policy check my.json results.jsonl":
// it classifies the newest saved result of every server, client and host
// with the policy again, and lists the rules of the policy file that
// decided nothing. Such a rule is often a misspelt name, or one for
// something the environment does not use; it can also be a rule for
// something the results simply do not show, so the list is a prompt to look,
// not a list of mistakes.
func checkPolicyUse(path, site string, pol *policy.Policy) error {
	records, warnings, err := results.Read(path)
	for _, warning := range warnings {
		fmt.Fprintln(stderr, "warning:", warning)
	}
	if err != nil {
		return err
	}
	if site != "" {
		records = results.BySite(records, site)
	}
	servers, clients, hosts, _ := results.Latest(records)
	if len(servers)+len(clients)+len(hosts) == 0 {
		if len(warnings) > 0 {
			return fmt.Errorf("%s has no results this version can read: see the warnings above", path)
		}
		return fmt.Errorf("%s has no results in it", path)
	}

	pol.TrackUse()
	judgeRecords(servers, clients, hosts, pol)

	fmt.Fprintf(stdout, "Policy %s, checked against the newest results in %s (%s, %s, %s).\n",
		pol.Source, path, wording.Count(len(servers), "server"), wording.Count(len(clients), "client"), wording.Count(len(hosts), "host"))
	unused := pol.UnusedRules()
	if len(unused) == 0 {
		fmt.Fprintln(stdout, "Every rule in the policy file decided something.")
		return nil
	}
	fmt.Fprintf(stdout, "%s in the policy file decided nothing:\n", wording.Count(len(unused), "rule"))
	for _, rule := range unused {
		fmt.Fprintln(stdout, "  "+rule)
	}
	fmt.Fprintln(stdout, "A rule decides nothing when no result uses that name (a misspelling, or something not in use in these\n"+
		"results), or when a more specific rule always takes its place.")
	return nil
}
