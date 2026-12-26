package handler

import (
	"net/http"
	"time"

	"singfleet/server/internal/service"
)

func (a *API) activeDevices(_ http.ResponseWriter, r *http.Request) (any, error) {
	return service.QueryActiveDevices(r.Context(), a.db, time.Now().Unix())
}
