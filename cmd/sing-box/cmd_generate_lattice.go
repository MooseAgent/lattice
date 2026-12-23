package main

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/lattice/wire"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/spf13/cobra"
)

var commandGenerateLatticeMasterKey = &cobra.Command{
	Use:   "lattice-master-key",
	Short: "Generate a Lattice hub master key",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		os.Stdout.WriteString(wire.NewKey().String() + "\n")
	},
}

var (
	latticeMasterKey string
	latticeName      string
	latticeAddress   []string
	latticeTags      []string
)

var commandGenerateLatticeClient = &cobra.Command{
	Use:   "lattice-client",
	Short: "Issue a Lattice client: prints the hub clients entry and the client endpoint",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if err := generateLatticeClient(); err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	flags := commandGenerateLatticeClient.Flags()
	flags.StringVar(&latticeMasterKey, "master-key", "", "hub master key (default $LATTICE_MASTER_KEY)")
	flags.StringVar(&latticeName, "name", "", "client name")
	flags.StringSliceVar(&latticeAddress, "address", nil, "mesh address, e.g. 100.100.0.2/32")
	flags.StringSliceVar(&latticeTags, "tags", nil, "ACL tags")
	commandGenerate.AddCommand(commandGenerateLatticeMasterKey)
	commandGenerate.AddCommand(commandGenerateLatticeClient)
}

func generateLatticeClient() error {
	if latticeMasterKey == "" {
		latticeMasterKey = os.Getenv("LATTICE_MASTER_KEY")
	}
	if latticeMasterKey == "" {
		return errors.New("no master key: pass --master-key or set LATTICE_MASTER_KEY")
	}
	master, err := wire.ParseKey(latticeMasterKey)
	if err != nil {
		return E.Cause(err, "master key")
	}
	if len(latticeAddress) == 0 {
		return errors.New("no address: pass --address, for example 100.100.0.2/32")
	}
	var address []netip.Prefix
	for _, text := range latticeAddress {
		prefix, err := netip.ParsePrefix(text)
		if err != nil {
			return E.Cause(err, "address ", text)
		}
		address = append(address, prefix)
	}
	id := wire.NewID()
	output := map[string]any{
		"hub_clients_entry": map[string]any{
			id.String(): map[string]any{"name": latticeName, "address": address, "tags": latticeTags},
		},
		"client_endpoint": map[string]any{
			"type":    "lattice-client",
			"id":      id,
			"key":     wire.ClientKey(master, id),
			"address": address,
		},
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}
