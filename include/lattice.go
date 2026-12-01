package include

import (
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/protocol/lattice"
)

func registerLatticeEndpoint(registry *endpoint.Registry) {
	lattice.RegisterEndpoint(registry)
}

func registerLatticeService(registry *service.Registry) {
	lattice.RegisterService(registry)
}
