package nethttp

import (
	"context"
	"net/http"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
	"github.com/xiak/matrix/app/service/iam/internal/usecase/identityaccess"
	"github.com/xiak/matrix/app/service/internal/processhttp"
)

const federationPath = "/v1/auth/federation"
const challengeCookie = "__Host-matrix-federation"

// FederationProtocol is the private adapter boundary for browser handshakes.
type FederationProtocol interface {
	Start(iamv1.StartFederationRequest, uint64) (string, string, error)
	Logout(identityaccess.FederationLogin) (string, string, error)
	Callback(context.Context, *http.Request, iamv1.AccountID, string, string, bool) (identityaccess.FederationProof, error)
}

type federationWorkflow interface {
	FederationSettings(context.Context, iamv1.Secret, string, *iamv1.SetFederationRequest) (iamv1.FederationSettings, error)
	FederationVersion(context.Context, iamv1.StartFederationRequest) (uint64, error)
	CompleteFederation(context.Context, identityaccess.FederationProof) (iamv1.Session, iamv1.Secret, error)
	LogoutFederation(context.Context, iamv1.Secret, iamv1.LogoutRequest) (identityaccess.FederationLogin, error)
}

func (h *handler) registerFederation(m *http.ServeMux) {
	if _, ok := h.workflow.(federationWorkflow); !ok || h.config.Federation == nil {
		return
	}
	m.HandleFunc(federationPath, h.federationSettings)
	m.HandleFunc(federationPath+"/{provider}", h.federationSettings)
	m.HandleFunc(federationPath+"/start", h.startFederation)
	m.HandleFunc(federationPath+"/logout", h.logoutFederation)
	m.HandleFunc(federationPath+"/{account}/{provider}/callback", h.federationCallback)
	m.HandleFunc(federationPath+"/{account}/{provider}/signed-out", h.federationCallback)
}

func (h *handler) federationSettings(w http.ResponseWriter, r *http.Request) {
	credential, ok := bearerCredential(w, r)
	if !ok {
		return
	}
	id := r.PathValue("provider")
	var cmd *iamv1.SetFederationRequest
	if id == "" {
		if !h.requireMethod(w, r, http.MethodGet) || !rejectQueryAndBody(w, r) {
			return
		}
	} else {
		if !h.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
			return
		}
		body, ok := decodeJSON[iamv1.SetFederationRequest](h, w, r)
		if !ok {
			return
		}
		cmd = &body
	}
	result, err := h.workflow.(federationWorkflow).FederationSettings(r.Context(), credential, id, cmd)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func setChallenge(w http.ResponseWriter, cookie string) {
	age := 300
	if cookie == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: challengeCookie, Value: cookie, Path: "/", MaxAge: age, Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode})
}

func (h *handler) startFederation(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
		return
	}
	if !processhttp.IsBrowserSessionRequest(r) || len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Matrix-Subject-Credential")) > 0 {
		writeAuthenticationProblem(w, r)
		return
	}
	body, ok := decodeJSON[iamv1.StartFederationRequest](h, w, r)
	if !ok {
		return
	}
	version, err := h.workflow.(federationWorkflow).FederationVersion(r.Context(), body)
	if err != nil {
		writeAuthenticationProblem(w, r)
		return
	}
	target, cookie, err := h.config.Federation.Start(body, version)
	if err != nil {
		h.writeError(w, r, identityaccess.ErrUnavailable)
		return
	}
	setChallenge(w, cookie)
	writeJSON(w, http.StatusOK, iamv1.FederationRedirect{RedirectURL: target})
}

func (h *handler) logoutFederation(w http.ResponseWriter, r *http.Request) {
	if !h.requireMethod(w, r, http.MethodPost) || !rejectQuery(w, r) {
		return
	}
	if !processhttp.IsBrowserSessionRequest(r) {
		writeAuthenticationProblem(w, r)
		return
	}
	credential, ok := bearerCredential(w, r)
	if !ok {
		return
	}
	body, ok := decodeJSON[iamv1.LogoutRequest](h, w, r)
	if !ok {
		return
	}
	login, err := h.workflow.(federationWorkflow).LogoutFederation(r.Context(), credential, body)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	processhttp.ClearBrowserSessions(w, h.config.BrowserOrigin)
	target, cookie, err := h.config.Federation.Logout(login)
	if err != nil {
		target = h.config.BrowserOrigin + "/console/?sso=local-logout"
	} else {
		setChallenge(w, cookie)
	}
	writeJSON(w, http.StatusOK, iamv1.FederationRedirect{RedirectURL: target})
}

func (h *handler) federationCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	logout := r.Pattern == federationPath+"/{account}/{provider}/signed-out"
	next := "/console/?sso=failed"
	if logout {
		next = "/console/?sso=local-logout"
	}
	defer func() { w.Header().Set("Location", h.config.BrowserOrigin+next); w.WriteHeader(http.StatusSeeOther) }()
	cookies := r.CookiesNamed(challengeCookie)
	if len(cookies) != 1 || r.Header.Get("Authorization") != "" || processhttp.IsBrowserSessionRequest(r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512*1024)
	proof, err := h.config.Federation.Callback(r.Context(), r, iamv1.AccountID(r.PathValue("account")), r.PathValue("provider"), cookies[0].Value, logout)
	if err != nil {
		return
	}
	setChallenge(w, "")
	if logout {
		next = "/console/?sso=logout"
		return
	}
	session, credential, err := h.workflow.(federationWorkflow).CompleteFederation(r.Context(), proof)
	if err != nil {
		return
	}
	secret := credential.CopyBytes()
	defer clear(secret)
	if processhttp.SetFederatedBrowserSession(w, h.config.BrowserOrigin, string(secret), session.ExpiresAt) == nil {
		next = "/console/"
	}
}
