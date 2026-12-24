package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"
	"github.com/xiak/matrix/app/service/installation/internal/cluster"
	"github.com/xiak/matrix/app/service/internal/processmtls"
)

func newClusterCommand(out io.Writer, format *string) *cobra.Command {
	group := &cobra.Command{Use: "cluster", Short: "Manage the installation's private service directory", Args: cobra.NoArgs}
	for _, op := range []string{"apply", "discover"} {
		var dir, file, service string
		cmd := &cobra.Command{Use: op, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
			var d processmtls.Directory
			var err error
			switch op {
			case "apply":
				d, err = cluster.Apply(dir, file)
			case "discover":
				d, err = d.Refresh(dir)
			}
			if err != nil || d.Revision == 0 {
				return &invocationError{subject: SubjectPlatform, action: "CLUSTER_DIRECTORY", usage: true, err: processmtls.ErrDirectory}
			}
			type endpoint struct{ Node, Domain, State, Address string }
			rows := []endpoint{}
			for _, n := range d.Nodes {
				address := n.Address
				if service != "" {
					address, err = d.Resolve(n.Name, service)
					if err != nil {
						continue
					}
				}
				rows = append(rows, endpoint{n.Name, n.Domain, n.State, address})
			}
			if outputFormat(*format) == formatJSON {
				return json.NewEncoder(out).Encode(struct {
					Installation string
					Revision     uint64
					Nodes        []endpoint
				}{d.Installation, d.Revision, rows})
			}
			if _, err = fmt.Fprintf(out, "%s revision %d\n", d.Installation, d.Revision); err != nil {
				return err
			}
			for _, n := range rows {
				if _, err = fmt.Fprintln(out, n.Node, n.Domain, n.State, n.Address); err != nil {
					return err
				}
			}
			return nil
		}}
		cmd.Flags().StringVar(&dir, "directory", "", "absolute path to the protected directory")
		_ = cmd.MarkFlagRequired("directory")
		if op == "apply" {
			cmd.Flags().StringVar(&file, "file", "", "approved next inventory")
			_ = cmd.MarkFlagRequired("file")
		} else {
			cmd.Flags().StringVar(&service, "service", "", "select active endpoints for a service")
		}
		group.AddCommand(cmd)
	}
	group.AddCommand(newTimeHealthCommand(out, format))
	return group
}

func newTimeHealthCommand(out io.Writer, format *string) *cobra.Command {
	var dir, node string
	var references []string
	cmd := &cobra.Command{Use: "time-health", Short: "Check this node against an admitted private NTP reference", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		invalid := &invocationError{subject: SubjectPlatform, action: "CLUSTER_TIME_HEALTH", usage: true, err: processmtls.ErrDirectory}
		d, err := (processmtls.Directory{}).Refresh(dir)
		if err != nil {
			return invalid
		}
		report, err := cluster.CheckTime(cmd.Context(), d, node, references...)
		if err != nil {
			if cmd.Context().Err() != nil {
				return &invocationError{subject: SubjectPlatform, action: "CLUSTER_TIME_HEALTH", err: cmd.Context().Err()}
			}
			return invalid
		}
		if outputFormat(*format) == formatJSON {
			err = json.NewEncoder(out).Encode(report)
		} else {
			selected := report.Reference
			if selected == "" {
				selected = "none"
			}
			_, err = fmt.Fprintf(out, "%s against %s: %s (%s), kernel synchronized=%t\n", node, selected, report.Status, report.Reason, report.KernelSynchronized)
			for _, src := range report.Sources {
				if err != nil {
					return err
				}
				_, err = fmt.Fprintf(out, "reference=%s domain=%s %s (%s)\n", src.Reference, src.Domain, src.Status, src.Reason)
			}
			if err == nil && report.ReferenceSpreadUS != nil {
				_, err = fmt.Fprintf(out, "reference spread=%d us\n", *report.ReferenceSpreadUS)
			}
			if m := report.Measurement; err == nil && m != nil {
				_, err = fmt.Fprintf(out, "offset=%d us worst=%d us spread=%d us max RTT=%d us stratum=%d\n", m.OffsetUS, m.WorstOffsetUS, m.SpreadUS, m.MaxRTTUS, m.Stratum)
			}
		}
		if err != nil {
			return err
		}
		if report.Status != "healthy" {
			return &invocationError{subject: SubjectPlatform, action: "CLUSTER_TIME_HEALTH", err: mustFault(FaultVerification, "NODE_TIME_OUTSIDE_TARGET")}
		}
		return nil
	}}
	cmd.Flags().StringVar(&dir, "directory", "", "protected installation directory")
	cmd.Flags().StringVar(&node, "node", "", "local member name")
	cmd.Flags().StringArrayVar(&references, "reference", nil, "registered NTP member, repeat in preference order (up to four)")
	for _, name := range []string{"directory", "node", "reference"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}
