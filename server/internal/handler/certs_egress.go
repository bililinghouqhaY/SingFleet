package handler

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"singfleet/server/internal/db"
	"singfleet/server/internal/service"
)

func (a *API) certRoutes(r chi.Router) {
	r.Get("/acme-config", wrap(a.getACMEConfig))
	r.Put("/acme-config", wrap(a.putACMEConfig))
	r.Get("/", wrap(a.listCerts))
	r.Post("/", wrap(a.createCert))
	r.Put("/{id}", wrap(a.updateCert))
	r.Post("/{id}/issue", wrap(a.issueCert))
	r.Delete("/{id}", wrap(a.deleteCert))
}

func (a *API) egressProxyRoutes(r chi.Router) {
	r.Get("/", wrap(a.listEgressProxies))
	r.Post("/", wrap(a.createEgressProxy))
	r.Put("/{id}", wrap(a.updateEgressProxy))
	r.Delete("/{id}", wrap(a.deleteEgressProxy))
	r.Post("/{id}/test", wrap(a.testEgressProxy))
}

func parsePositiveID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id < 1 {
		return 0, bad("invalid id")
	}
	return id, nil
}

func (a *API) getACMEConfig(_ http.ResponseWriter, r *http.Request) (any, error) {
	return service.GetACMEConfig(r.Context(), a.reader())
}

func (a *API) putACMEConfig(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body service.ACMEConfigUpdate
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return service.SaveACMEConfig(r.Context(), a.db, body)
}

func (a *API) listCerts(_ http.ResponseWriter, r *http.Request) (any, error) {
	items, err := service.ListTLSCertificates(r.Context(), a.reader())
	if err != nil {
		return nil, err
	}
	return db.Record{"items": items}, nil
}

func (a *API) createCert(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body service.TLSCertificateInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return service.CreateTLSCertificate(r.Context(), a.db, body)
}

func (a *API) updateCert(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := parsePositiveID(r)
	if err != nil {
		return nil, err
	}
	var body service.TLSCertificateInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return service.UpdateTLSCertificate(r.Context(), a.db, id, body)
}

func (a *API) issueCert(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := parsePositiveID(r)
	if err != nil {
		return nil, err
	}
	// Detach from HTTP request cancellation so reverse proxy idle timeouts (60-100s)
	// cannot abort an in-flight Let's Encrypt DNS-01 issuance after TXT records are created.
	issueCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 4*time.Minute)
	defer cancel()
	cert, err := service.IssueACMECertificate(issueCtx, a.db, id)
	if a.tg != nil {
		if err != nil {
			a.tg.Notify(service.Alert{
				Key:     fmt.Sprintf("acme-issue-fail:%d:%d", id, time.Now().Unix()/300),
				Message: fmt.Sprintf("ACME 证书签发失败：证书 #%d — %s", id, service.SanitizeACMEError(err)),
			})
		} else {
			a.tg.Notify(service.Alert{
				Key:     fmt.Sprintf("acme-issue-ok:%d:%d", cert.ID, cert.NotAfter),
				Message: fmt.Sprintf("ACME 证书签发成功：%s（到期 %s），关联节点将在下次心跳自动生效", cert.Name, time.Unix(cert.NotAfter, 0).UTC().Format("2006-01-02")),
			})
		}
	}
	return cert, err
}

func (a *API) deleteCert(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := parsePositiveID(r)
	if err != nil {
		return nil, err
	}
	if err := service.DeleteTLSCertificate(r.Context(), a.db, id); err != nil {
		return nil, err
	}
	return db.Record{"ok": true}, nil
}

func (a *API) listEgressProxies(_ http.ResponseWriter, r *http.Request) (any, error) {
	items, err := service.ListEgressProxies(r.Context(), a.reader())
	if err != nil {
		return nil, err
	}
	return db.Record{"items": items}, nil
}

func (a *API) createEgressProxy(_ http.ResponseWriter, r *http.Request) (any, error) {
	var body service.EgressProxyInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	return service.CreateEgressProxy(r.Context(), a.db, body)
}

func (a *API) updateEgressProxy(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := parsePositiveID(r)
	if err != nil {
		return nil, err
	}
	var body service.EgressProxyInput
	if err := decode(r, &body); err != nil {
		return nil, err
	}
	prev, prevErr := service.GetEgressProxy(r.Context(), a.db, id)
	updated, err := service.UpdateEgressProxy(r.Context(), a.db, id, body)
	if err == nil && prevErr == nil && prev.Enabled != updated.Enabled && a.tg != nil {
		stateText := "已启用"
		if !updated.Enabled {
			stateText = fmt.Sprintf("已停用（%d 条绑定线路已切换为 Fail-Closed 阻断，不回落直连）", updated.EndpointCount)
		}
		a.tg.Notify(service.Alert{
			Key:     fmt.Sprintf("egress-state:%d:%t:%d", updated.ID, updated.Enabled, time.Now().Unix()/60),
			Message: fmt.Sprintf("静态代理出口状态变更：%s（%s %s:%d）%s", updated.Name, updated.Protocol, updated.Server, updated.Port, stateText),
		})
	}
	return updated, err
}

func (a *API) deleteEgressProxy(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := parsePositiveID(r)
	if err != nil {
		return nil, err
	}
	if err := service.DeleteEgressProxy(r.Context(), a.db, id); err != nil {
		return nil, err
	}
	return db.Record{"ok": true}, nil
}

func (a *API) testEgressProxy(_ http.ResponseWriter, r *http.Request) (any, error) {
	id, err := parsePositiveID(r)
	if err != nil {
		return nil, err
	}
	return service.TestEgressProxy(r.Context(), a.db, id)
}
