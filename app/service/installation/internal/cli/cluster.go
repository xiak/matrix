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
	return group
}
