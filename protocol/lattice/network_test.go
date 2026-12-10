package lattice

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestUntrackedHidesOnlyTheConnectionManager(t *testing.T) {
	ctx := service.ContextWithDefaultRegistry(context.Background())
	manager := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("test"))
	service.MustRegister[adapter.ConnectionManager](ctx, manager)
	type marker struct{}
	service.MustRegister[*marker](ctx, &marker{})

	hidden := untracked(ctx)
	require.Nil(t, service.FromContext[adapter.ConnectionManager](hidden))
	require.NotNil(t, service.FromContext[*marker](hidden))
	require.NotNil(t, service.FromContext[adapter.ConnectionManager](ctx), "the shared registry must stay intact")
}
