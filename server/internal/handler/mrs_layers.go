package handler

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"singplane/server/internal/db"
	"singplane/server/internal/service"
)

func (a *API) layerRoutes(r chi.Router, scope string) {
	r.Get("/layers", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		items, err := service.ListMRSLayers(r.Context(), a.db, scope)
		return db.Record{"items": items}, err
	}))
	r.Post("/layers", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		var in service.MRSLayerInput
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		layer, err := service.SaveMRSLayer(r.Context(), a.db, scope, 0, in)
		if err != nil {
			return nil, layerError(err)
		}
		return layer, nil
	}))
	r.Get("/layers/{id}", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id <= 0 {
			return nil, bad("invalid layer id")
		}
		layer, err := service.GetMRSLayer(r.Context(), a.db, scope, id)
		if err != nil {
			return nil, layerError(err)
		}
		return layer, nil
	}))
	r.Put("/layers/{id}", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id <= 0 {
			return nil, bad("invalid layer id")
		}
		var in service.MRSLayerInput
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		layer, err := service.SaveMRSLayer(r.Context(), a.db, scope, id, in)
		if err != nil {
			return nil, layerError(err)
		}
		return layer, nil
	}))
	r.Delete("/layers/{id}", wrap(func(_ http.ResponseWriter, r *http.Request) (any, error) {
		id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
		if err != nil || id <= 0 {
			return nil, bad("invalid layer id")
		}
		if err := service.DeleteMRSLayer(r.Context(), a.db, scope, id); err != nil {
			return nil, layerError(err)
		}
		return db.Record{"ok": true}, nil
	}))
}

func layerError(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if errors.Is(err, service.ErrLayerConflict) {
		return apiError{409, err.Error()}
	}
	if errors.Is(err, service.ErrLayerInput) {
		return bad(err.Error())
	}
	return previewError(err)
}

func (a *API) attachUserLayerIDs(r *http.Request, items []db.Record, scope string) error {
	if len(items) == 0 {
		return nil
	}
	layerMap, err := service.UserMRSLayerIDsMap(r.Context(), a.db, scope)
	if err != nil {
		return err
	}
	for _, item := range items {
		uid, _ := item["user_id"].(int64)
		ids := layerMap[uid]
		if ids == nil {
			ids = []int64{}
		}
		item["layer_ids"] = ids
	}
	return nil
}
