package main

// This file runs "clavesight licences".

import (
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/clavesight/clavesight/internal/licences"
)

// licencesCommand makes "clavesight licences". It answers to the American
// spelling too.
func licencesCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "licences",
		Aliases: []string{"licenses"},
		Short:   "Show the licences of Clavesight and the libraries in it",
		Args:    noArguments("licences takes no arguments"),
		RunE: func(*cobra.Command, []string) error {
			if _, err := io.WriteString(os.Stdout, licences.Text()); err != nil {
				return failure{err}
			}
			return nil
		},
	}
}
