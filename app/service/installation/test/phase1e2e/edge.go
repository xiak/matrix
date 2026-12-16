package phase1e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	auditv1 "github.com/xiak/matrix/api/audit/v1"
	iamv1 "github.com/xiak/matrix/api/iam/v1"
	installationv1 "github.com/xiak/matrix/api/installation/v1"
	paasv1 "github.com/xiak/matrix/api/paas/v1"
)

const (
	maximumHTTPBody             = 1024 * 1024
	maximumAuditAcceptancePages = (auditv1.MaxVerifyRecords + auditv1.MaxPageSize - 1) / auditv1.MaxPageSize
	jsonMediaType               = "application/json"
	problemJSONMediaType        = "application/problem+json"
)

type edgeClient struct {
	independent bool
	endpoint    string
	http        *http.Client
	forbidden   [][]byte
}

type httpResult struct {
	status int
	header http.Header
	body   []byte
}

type executionTargetTransitionResult struct {
	Before    paasv1.ExecutionTarget
	After     paasv1.ExecutionTarget
	Operation paasv1.Operation
	Action    paasv1.OperationAction
	Path      string
	Key       string
	IfMatch   string
}

type accessKeyBrowserRequestKind uint8

const (
	accessKeyBrowserRequestNone accessKeyBrowserRequestKind = iota
	accessKeyBrowserRequestCreate
	accessKeyBrowserRequestDisable
)

type accessKeyBrowserAttempt struct {
	kind          accessKeyBrowserRequestKind
	keyID         iamv1.AccessKeyID
	authorization [sha256.Size]byte
	create        iamv1.CreateAccessKeyRequest
	disable       iamv1.SetAccessKeyStatusRequest
}

type accessKeyBrowserAttemptContextKey struct{}

// accessKeyBrowserObserver is a test-only same-origin relay observation. It
// never supplies a bearer, Account selector, Matrix identity header or
// authorization result. Only the two exact management responses needed by
// the opt-in browser gate are decoded; their bytes continue unchanged to the
// browser and the one-time Secret never enters a marker or persisted fixture.
type accessKeyBrowserObserver struct {
	mu             sync.Mutex
	accountID      iamv1.AccountID
	userID         iamv1.PrincipalID
	sourceCIDR     string
	created        *iamv1.CreateAccessKeyResponse
	createdKey     iamv1.AccessKey
	createRequest  iamv1.CreateAccessKeyRequest
	disabled       *iamv1.SetAccessKeyStatusResponse
	disableRequest iamv1.SetAccessKeyStatusRequest
	authorization  [sha256.Size]byte
	createCount    int
	disableCount   int
	invalid        bool
	createReady    chan struct{}
	disableReady   chan struct{}
}

type accessKeyBrowserProxy struct {
	server    *httptest.Server
	transport *http.Transport
}

type clearingResponseBody struct {
	reader  *bytes.Reader
	content []byte
}

type clearingReplayBody struct {
	reader    *bytes.Reader
	content   []byte
	remainder io.ReadCloser
}

func (body *clearingResponseBody) Read(destination []byte) (int, error) {
	if body == nil || body.reader == nil {
		return 0, io.EOF
	}
	count, err := body.reader.Read(destination)
	if errors.Is(err, io.EOF) {
		clear(body.content)
		body.content = nil
	}
	return count, err
}

func (body *clearingResponseBody) Close() error {
	if body != nil {
		clear(body.content)
		body.content = nil
		body.reader = nil
	}
	return nil
}

func (body *clearingReplayBody) Read(destination []byte) (int, error) {
	if body == nil {
		return 0, io.EOF
	}
	if body.reader != nil {
		count, err := body.reader.Read(destination)
		if count != 0 {
			return count, err
		}
		if !errors.Is(err, io.EOF) {
			return 0, err
		}
		clear(body.content)
		body.content = nil
		body.reader = nil
	}
	if body.remainder == nil {
		return 0, io.EOF
	}
	return body.remainder.Read(destination)
}

func (body *clearingReplayBody) Close() error {
	if body == nil {
		return nil
	}
	clear(body.content)
	body.content = nil
	body.reader = nil
	if body.remainder == nil {
		return nil
	}
	err := body.remainder.Close()
	body.remainder = nil
	return err
}

func newAccessKeyBrowserObserver(
	accountID iamv1.AccountID,
	userID iamv1.PrincipalID,
	sourceCIDR string,
) *accessKeyBrowserObserver {
	return &accessKeyBrowserObserver{
		accountID: accountID, userID: userID, sourceCIDR: sourceCIDR,
		createReady: make(chan struct{}, 1), disableReady: make(chan struct{}, 1),
	}
}

func startAccessKeyBrowserProxy(endpoint string, observer *accessKeyBrowserObserver) (*accessKeyBrowserProxy, error) {
	target, err := url.Parse(endpoint)
	if err != nil || target.Scheme != "http" || target.Host == "" || target.User != nil ||
		target.Path != "" || target.RawQuery != "" || target.Fragment != "" || observer == nil {
		return nil, errors.New("browser AccessKey relay input is invalid")
	}
	transport := &http.Transport{
		Proxy: nil, DisableCompression: true, MaxIdleConns: 4,
		IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = transport
	direct := proxy.Director
	proxy.Director = func(request *http.Request) {
		direct(request)
		request.Host = target.Host
		request.Header.Del("Accept-Encoding")
		request.Header.Del("Forwarded")
		request.Header.Del("X-Forwarded-Host")
		request.Header.Del("X-Forwarded-Proto")
		// A nil slice is the ReverseProxy contract for suppressing its
		// otherwise automatic X-Forwarded-For injection.
		request.Header["X-Forwarded-For"] = nil
	}
	proxy.ModifyResponse = observer.observeResponse
	proxy.ErrorHandler = func(response http.ResponseWriter, _ *http.Request, _ error) {
		observer.reject()
		response.Header().Set("Content-Type", "text/plain; charset=utf-8")
		response.WriteHeader(http.StatusBadGateway)
		_, _ = response.Write([]byte("browser relay upstream unavailable\n"))
	}
	server := httptest.NewUnstartedServer(observer.wrap(proxy))
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.Config.ReadTimeout = 15 * time.Second
	server.Config.WriteTimeout = 15 * time.Second
	server.Start()
	return &accessKeyBrowserProxy{server: server, transport: transport}, nil
}

func (proxy *accessKeyBrowserProxy) URL() string {
	if proxy == nil || proxy.server == nil {
		return ""
	}
	return proxy.server.URL
}

func (proxy *accessKeyBrowserProxy) close() {
	if proxy == nil {
		return
	}
	if proxy.server != nil {
		proxy.server.Close()
	}
	if proxy.transport != nil {
		proxy.transport.CloseIdleConnections()
	}
}

func (observer *accessKeyBrowserObserver) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		attempt, observed := observer.readAttempt(request)
		if observed {
			request = request.WithContext(context.WithValue(request.Context(), accessKeyBrowserAttemptContextKey{}, attempt))
		}
		next.ServeHTTP(response, request)
	})
}

func (observer *accessKeyBrowserObserver) readAttempt(
	request *http.Request,
) (*accessKeyBrowserAttempt, bool) {
	kind, keyID := observer.requestKind(request)
	if kind == accessKeyBrowserRequestNone {
		return nil, false
	}
	if request.ContentLength > iamv1.MaxRequestBytes {
		observer.reject()
		return nil, false
	}
	content, err := io.ReadAll(io.LimitReader(request.Body, iamv1.MaxRequestBytes+1))
	if int64(len(content)) > iamv1.MaxRequestBytes {
		request.Body = &clearingReplayBody{
			reader: bytes.NewReader(content), content: content, remainder: request.Body,
		}
		observer.reject()
		return nil, false
	}
	closeErr := request.Body.Close()
	forward := bytes.Clone(content)
	request.Body = &clearingResponseBody{reader: bytes.NewReader(forward), content: forward}
	request.ContentLength = int64(len(content))
	if err != nil || closeErr != nil ||
		!strings.HasPrefix(request.Header.Get("Authorization"), "Bearer ") {
		clear(content)
		observer.reject()
		return nil, false
	}
	defer clear(content)
	attempt := &accessKeyBrowserAttempt{
		kind: kind, keyID: keyID,
		authorization: sha256.Sum256([]byte(request.Header.Get("Authorization"))),
	}
	switch kind {
	case accessKeyBrowserRequestCreate:
		if decodeOne(content, &attempt.create) != nil || iamv1.ValidateCreateAccessKeyRequest(attempt.create) != nil ||
			!validAccessKeyBrowserRequestID(attempt.create.RequestID, "ui-access-key-create-") ||
			len(attempt.create.NetworkRestrictions.AllowedSourceCIDRs) != 1 ||
			attempt.create.NetworkRestrictions.AllowedSourceCIDRs[0] != observer.sourceCIDR {
			observer.reject()
			return nil, false
		}
	case accessKeyBrowserRequestDisable:
		if decodeOne(content, &attempt.disable) != nil || iamv1.ValidateSetAccessKeyStatusRequest(attempt.disable) != nil ||
			attempt.disable.Status != iamv1.AccessKeyDisabled ||
			!validAccessKeyBrowserRequestID(attempt.disable.RequestID, "ui-access-key-status-") {
			observer.reject()
			return nil, false
		}
	default:
		observer.reject()
		return nil, false
	}
	return attempt, true
}

func validAccessKeyBrowserRequestID(value, prefix string) bool {
	// This is evidence that the request came through the frozen page intent
	// format; it is deliberately not treated as an IAM HTTP API contract.
	if len(value) != len(prefix)+32 || !strings.HasPrefix(value, prefix) {
		return false
	}
	_, err := hex.DecodeString(value[len(prefix):])
	return err == nil && value[len(prefix):] == strings.ToLower(value[len(prefix):])
}

func (observer *accessKeyBrowserObserver) requestKind(request *http.Request) (accessKeyBrowserRequestKind, iamv1.AccessKeyID) {
	if observer == nil || request == nil || request.Method != http.MethodPost {
		return accessKeyBrowserRequestNone, ""
	}
	collection := "/api/iam/v1/users/" + url.PathEscape(string(observer.userID)) + "/access-keys"
	if request.URL.Path == collection {
		return accessKeyBrowserRequestCreate, ""
	}
	if !strings.HasPrefix(request.URL.Path, collection+"/") || !strings.HasSuffix(request.URL.Path, ":set-status") {
		return accessKeyBrowserRequestNone, ""
	}
	encoded := strings.TrimSuffix(strings.TrimPrefix(request.URL.Path, collection+"/"), ":set-status")
	decoded, err := url.PathUnescape(encoded)
	if err != nil || iamv1.ValidateID("accessKeyId", decoded) != nil {
		observer.reject()
		return accessKeyBrowserRequestNone, ""
	}
	return accessKeyBrowserRequestDisable, iamv1.AccessKeyID(decoded)
}

func (observer *accessKeyBrowserObserver) observeResponse(response *http.Response) error {
	attempt, _ := response.Request.Context().Value(accessKeyBrowserAttemptContextKey{}).(*accessKeyBrowserAttempt)
	if attempt == nil {
		return nil
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, maximumHTTPBody+1))
	closeErr := response.Body.Close()
	response.Body = &clearingResponseBody{reader: bytes.NewReader(content), content: content}
	response.ContentLength = int64(len(content))
	response.Header.Set("Content-Length", strconv.Itoa(len(content)))
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || closeErr != nil || len(content) > maximumHTTPBody || mediaErr != nil ||
		mediaType != "application/json" || response.Header.Get("Content-Encoding") != "" {
		observer.reject()
		return nil
	}
	switch attempt.kind {
	case accessKeyBrowserRequestCreate:
		var created iamv1.CreateAccessKeyResponse
		if response.StatusCode != http.StatusCreated || response.Header.Get("Cache-Control") != "no-store" ||
			decodeOne(content, &created) != nil || iamv1.ValidateCreateAccessKeyResponse(created) != nil ||
			created.Outcome != "APPLIED" || !created.Secret.Present() || created.Key.ResourceVersion != 1 ||
			created.Key.AccountID != observer.accountID || created.Key.UserID != observer.userID ||
			created.Key.Status != iamv1.AccessKeyEnabled || created.Key.CredentialState != iamv1.AccessKeyCredentialCurrent ||
			len(created.Key.NetworkRestrictions.AllowedSourceCIDRs) != 1 ||
			created.Key.NetworkRestrictions.AllowedSourceCIDRs[0] != observer.sourceCIDR {
			created.Secret = iamv1.Secret{}
			observer.reject()
			return nil
		}
		observer.recordCreate(attempt, created)
	case accessKeyBrowserRequestDisable:
		var disabled iamv1.SetAccessKeyStatusResponse
		if response.StatusCode != http.StatusOK || decodeOne(content, &disabled) != nil ||
			iamv1.ValidateSetAccessKeyStatusResponse(disabled) != nil || disabled.Outcome != "APPLIED" ||
			disabled.Key.AccountID != observer.accountID ||
			disabled.Key.UserID != observer.userID || disabled.Key.ID != attempt.keyID ||
			disabled.Key.Status != iamv1.AccessKeyDisabled ||
			disabled.Key.CredentialState != iamv1.AccessKeyCredentialCurrent ||
			disabled.Key.ResourceVersion != attempt.disable.AccessKeyResourceVersion+1 ||
			len(disabled.Key.NetworkRestrictions.AllowedSourceCIDRs) != 1 ||
			disabled.Key.NetworkRestrictions.AllowedSourceCIDRs[0] != observer.sourceCIDR {
			observer.reject()
			return nil
		}
		observer.recordDisable(attempt, disabled)
	default:
		observer.reject()
	}
	return nil
}

func (observer *accessKeyBrowserObserver) recordCreate(
	attempt *accessKeyBrowserAttempt,
	created iamv1.CreateAccessKeyResponse,
) {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	observer.createCount++
	if observer.invalid || observer.createCount != 1 || observer.created != nil || observer.disabled != nil {
		created.Secret = iamv1.Secret{}
		observer.invalid = true
		return
	}
	observer.created = &created
	observer.createdKey = created.Key
	observer.createRequest = attempt.create
	observer.authorization = attempt.authorization
	select {
	case observer.createReady <- struct{}{}:
	default:
		observer.invalid = true
	}
}

func (observer *accessKeyBrowserObserver) recordDisable(
	attempt *accessKeyBrowserAttempt,
	disabled iamv1.SetAccessKeyStatusResponse,
) {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	observer.disableCount++
	if observer.invalid || observer.disableCount != 1 || observer.createdKey.ID == "" || observer.disabled != nil ||
		attempt.keyID != observer.createdKey.ID || attempt.disable.AccessKeyResourceVersion != observer.createdKey.ResourceVersion ||
		attempt.authorization != observer.authorization {
		observer.invalid = true
		return
	}
	observer.disabled = &disabled
	observer.disableRequest = attempt.disable
	select {
	case observer.disableReady <- struct{}{}:
	default:
		observer.invalid = true
	}
}

func (observer *accessKeyBrowserObserver) reject() {
	if observer == nil {
		return
	}
	observer.mu.Lock()
	observer.invalid = true
	observer.mu.Unlock()
}

func (observer *accessKeyBrowserObserver) takeCreate() (
	iamv1.CreateAccessKeyRequest,
	iamv1.CreateAccessKeyResponse,
	error,
) {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if observer.invalid || observer.createCount != 1 || observer.created == nil {
		return iamv1.CreateAccessKeyRequest{}, iamv1.CreateAccessKeyResponse{}, errors.New("browser AccessKey create observation is incomplete")
	}
	created := *observer.created
	observer.created.Secret = iamv1.Secret{}
	observer.created = nil
	return observer.createRequest, created, nil
}

func (observer *accessKeyBrowserObserver) takeDisable() (
	iamv1.SetAccessKeyStatusRequest,
	iamv1.SetAccessKeyStatusResponse,
	error,
) {
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if observer.invalid || observer.createCount != 1 || observer.disableCount != 1 || observer.disabled == nil {
		return iamv1.SetAccessKeyStatusRequest{}, iamv1.SetAccessKeyStatusResponse{}, errors.New("browser AccessKey disable observation is incomplete")
	}
	disabled := *observer.disabled
	observer.disabled = nil
	return observer.disableRequest, disabled, nil
}

func (observer *accessKeyBrowserObserver) clear() {
	if observer == nil {
		return
	}
	observer.mu.Lock()
	if observer.created != nil {
		observer.created.Secret = iamv1.Secret{}
	}
	observer.created = nil
	observer.createdKey = iamv1.AccessKey{}
	observer.disabled = nil
	observer.mu.Unlock()
}

func newEdgeClient(endpoint string) *edgeClient {
	return &edgeClient{
		endpoint: endpoint,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				Proxy:                 nil,
				DisableCompression:    true,
				DisableKeepAlives:     false,
				MaxIdleConns:          4,
				IdleConnTimeout:       30 * time.Second,
				ResponseHeaderTimeout: 5 * time.Second,
			},
		},
	}
}

func (client *edgeClient) close() {
	if client == nil {
		return
	}
	if client.http != nil {
		client.http.CloseIdleConnections()
	}
	for _, value := range client.forbidden {
		clear(value)
	}
	client.forbidden = nil
}

func (client *edgeClient) addForbidden(values ...[]byte) {
	for _, value := range values {
		if len(value) != 0 {
			client.forbidden = append(client.forbidden, bytes.Clone(value))
		}
	}
}

func (client *edgeClient) json(
	ctx context.Context,
	method, path string,
	bearer []byte,
	body any,
	headers map[string]string,
	wantStatus ...int,
) (httpResult, error) {
	return client.jsonWithResponseMediaType(
		ctx, method, path, bearer, body, headers, "", wantStatus...,
	)
}

func (client *edgeClient) problem(
	ctx context.Context,
	method, path string,
	bearer []byte,
	body any,
	headers map[string]string,
	wantStatus ...int,
) (httpResult, error) {
	return client.jsonWithResponseMediaType(
		ctx, method, path, bearer, body, headers, problemJSONMediaType, wantStatus...,
	)
}

func (client *edgeClient) jsonWithResponseMediaType(
	ctx context.Context,
	method, path string,
	bearer []byte,
	body any,
	headers map[string]string,
	wantMediaType string,
	wantStatus ...int,
) (httpResult, error) {
	var encoded []byte
	var err error
	if body != nil {
		encoded, err = json.Marshal(body)
		if err != nil {
			return httpResult{}, errors.New("encode HTTP request failed")
		}
	}
	prefix := ""
	if client.independent {
		for _, service := range []string{"paas", "devops"} {
			if strings.HasPrefix(path, "/api/"+service+"/v1/") {
				prefix = "/api/platform/" + service
				path = prefix + strings.TrimPrefix(path, "/api/"+service)
			}
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, client.endpoint+path, bytes.NewReader(encoded))
	if err != nil {
		clear(encoded)
		return httpResult{}, errors.New("construct HTTP request failed")
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if len(bearer) != 0 {
		request.Header.Set("Authorization", "Bearer "+string(bearer))
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := client.http.Do(request)
	clear(encoded)
	if err != nil {
		return httpResult{}, errors.New("HTTP request failed")
	}
	defer response.Body.Close()
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if wantMediaType == "" {
		wantMediaType = jsonMediaType
		if response.StatusCode >= http.StatusBadRequest {
			wantMediaType = problemJSONMediaType
		}
	}
	content, readErr := io.ReadAll(io.LimitReader(response.Body, maximumHTTPBody+1))
	if readErr != nil {
		clear(content)
		return httpResult{status: response.StatusCode}, fail("http-response-read")
	}
	if len(content) > maximumHTTPBody {
		clear(content)
		return httpResult{status: response.StatusCode}, fail("http-response-limit")
	}
	if mediaErr != nil || mediaType != wantMediaType || response.Header.Get("Content-Encoding") != "" {
		clear(content)
		return httpResult{status: response.StatusCode}, fail("http-response-contract")
	}
	if category := httpSensitiveMatch(content, client.forbidden); category != "" {
		clear(content)
		return httpResult{status: response.StatusCode}, fail(category)
	}
	accepted := false
	for _, status := range wantStatus {
		accepted = accepted || response.StatusCode == status
	}
	if !accepted {
		clear(content)
		return httpResult{status: response.StatusCode}, errors.New("HTTP response status failed")
	}
	if prefix != "" {
		for _, name := range []string{"Location", "Operation-Location"} {
			if location := response.Header.Get(name); location != "" {
				if !strings.HasPrefix(location, prefix+"/v1/") {
					clear(content)
					return httpResult{}, fail("isolated-operation-location")
				}
				response.Header.Set(name, strings.TrimPrefix(location, prefix))
			}
		}
	}
	return httpResult{status: response.StatusCode, header: response.Header.Clone(), body: content}, nil
}

// Classification does not relax the byte-for-byte leakage check. Short-code
// matches stay failures; only their closed category, never the matched bytes
// or surrounding response, can enter an acceptance diagnostic.
func httpSensitiveMatch(content []byte, forbidden [][]byte) string {
	category := ""
	for _, value := range forbidden {
		if len(value) == 0 || !bytes.Contains(content, value) {
			continue
		}
		shortCode := len(value) == 6
		for _, character := range value {
			shortCode = shortCode && character >= '0' && character <= '9'
		}
		if !shortCode {
			return "http-response-sensitive-match"
		}
		category = "http-response-short-code-match"
	}
	return category
}

type loginWire struct {
	LoginName string `json:"loginName"`
	Password  string `json:"password"`
	RequestID string `json:"requestId"`
}

type changePasswordWire struct {
	CurrentPassword     string `json:"currentPassword"`
	NewPassword         string `json:"newPassword"`
	RequestID           string `json:"requestId"`
	RevokeOtherSessions *bool  `json:"revokeOtherSessions,omitempty"`
}

// createUserWire keeps the Root-only no-boundary choice explicit. Omission is
// invalid because it could hide a stale client when delegated creation grows
// a required ceiling; JSON null is the intentional protected-Root request.
type createUserWire struct {
	LoginName          string                              `json:"loginName"`
	DisplayName        string                              `json:"displayName"`
	InitialPassword    string                              `json:"initialPassword"`
	PermissionBoundary *iamv1.CreateUserPermissionBoundary `json:"permissionBoundary"`
	RequestID          string                              `json:"requestId"`
}

type startNotificationContactWire struct {
	Email     string `json:"email"`
	Password  string `json:"password"`
	RequestID string `json:"requestId"`
}

type confirmNotificationContactWire struct {
	Code      string `json:"code"`
	RequestID string `json:"requestId"`
}

type verifyStepUpWire struct {
	RequestID string `json:"requestId"`
	Password  string `json:"password"`
	Code      string `json:"code"`
}

func (client *edgeClient) login(ctx context.Context, password []byte, requestID string) ([]byte, error) {
	result, err := client.loginNamed(ctx, "admin", password, "organization-default", "principal-admin", requestID)
	if err != nil {
		return nil, err
	}
	return result.Credential.CopyBytes(), nil
}

func (client *edgeClient) loginNamed(
	ctx context.Context, loginName string, password []byte,
	tenantID iamv1.AccountID, principalID iamv1.PrincipalID, requestID string,
) (iamv1.LoginResponse, error) {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/login", nil,
		loginWire{LoginName: loginName, Password: string(password), RequestID: requestID},
		nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.LoginResponse{}, err
	}
	defer clear(response.body)
	var result iamv1.LoginResponse
	if decodeOne(response.body, &result) != nil || iamv1.ValidateLoginResponse(result) != nil ||
		result.Session.PrincipalID != principalID || result.Session.AccountID != tenantID ||
		result.Session.Status != iamv1.SessionActive {
		return iamv1.LoginResponse{}, errors.New("IAM login response failed")
	}
	credential := result.Credential.CopyBytes()
	defer clear(credential)
	if len(credential) == 0 {
		return iamv1.LoginResponse{}, errors.New("IAM login credential failed")
	}
	return result, nil
}

func (client *edgeClient) changePassword(
	ctx context.Context,
	bearer, current, next []byte,
	retireBootstrap bool,
	revokeOtherSessions *bool,
) error {
	return client.changePasswordAs(
		ctx, bearer, current, next, "phase1-change-password", retireBootstrap, revokeOtherSessions,
	)
}

func (client *edgeClient) changePasswordAs(
	ctx context.Context,
	bearer, current, next []byte,
	requestID string,
	wantBootstrapFileRetirable bool,
	revokeOtherSessions *bool,
) error {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/password", bearer,
		changePasswordWire{
			CurrentPassword: string(current), NewPassword: string(next),
			RequestID: requestID, RevokeOtherSessions: revokeOtherSessions,
		},
		nil, http.StatusOK,
	)
	if err != nil {
		return err
	}
	defer clear(response.body)
	var result iamv1.ChangePasswordResponse
	if decodeOne(response.body, &result) != nil ||
		iamv1.ValidateChangePasswordResponse(result) != nil || result.BootstrapFileRetirable != wantBootstrapFileRetirable {
		return errors.New("IAM password change response failed")
	}
	return nil
}

func (client *edgeClient) startNotificationContactVerification(
	ctx context.Context,
	bearer, password []byte,
	email, requestID string,
) (iamv1.NotificationContactVerification, error) {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/notification-contact/verifications", bearer,
		startNotificationContactWire{
			Email: email, Password: string(password),
			RequestID: requestID,
		}, nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.NotificationContactVerification{}, err
	}
	defer clear(response.body)
	var result iamv1.NotificationContactVerification
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateNotificationContactVerification(result) != nil || result.Email != email ||
		result.RequestID != requestID || result.State != "PENDING" {
		return iamv1.NotificationContactVerification{}, errors.New("IAM notification contact start response failed")
	}
	return result, nil
}

func (client *edgeClient) startNotificationContactReplacementStepUp(
	ctx context.Context,
	bearer []byte,
	intent iamv1.NotificationContactReplacementIntent,
	factorRevision uint64,
	requestID string,
) (iamv1.StepUp, error) {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/step-up", bearer,
		iamv1.StartStepUpRequest{
			RequestID: requestID, Operation: iamv1.StepUpReplaceNotificationContact,
			ExpectedFactorRevision: factorRevision, NotificationContact: &intent,
		}, nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.StepUp{}, err
	}
	defer clear(response.body)
	var result iamv1.StepUp
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateStepUp(result) != nil || result.State != "PENDING" || result.RequestID != requestID ||
		result.Operation != iamv1.StepUpReplaceNotificationContact || result.ExpectedFactorRevision != factorRevision ||
		result.NotificationContact == nil || *result.NotificationContact != intent {
		return iamv1.StepUp{}, errors.New("IAM notification contact replacement step-up start failed")
	}
	return result, nil
}

func (client *edgeClient) verifyNotificationContactReplacementStepUp(
	ctx context.Context,
	bearer, password, code []byte,
	pending iamv1.StepUp,
	requestID string,
) (iamv1.StepUp, error) {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/step-up/"+pending.ID+":verify", bearer,
		verifyStepUpWire{RequestID: requestID, Password: string(password), Code: string(code)},
		nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.StepUp{}, err
	}
	defer clear(response.body)
	var result iamv1.StepUp
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateStepUp(result) != nil || result.ID != pending.ID || result.State != "PROVED" ||
		result.RequestID != pending.RequestID || result.Operation != pending.Operation ||
		result.ExpectedFactorRevision != pending.ExpectedFactorRevision || result.NotificationContact == nil ||
		pending.NotificationContact == nil || *result.NotificationContact != *pending.NotificationContact {
		return iamv1.StepUp{}, errors.New("IAM notification contact replacement step-up proof failed")
	}
	return result, nil
}

func (client *edgeClient) startNotificationContactReplacement(
	ctx context.Context,
	bearer []byte,
	proof iamv1.StepUp,
	requestID string,
) (iamv1.NotificationContactVerification, error) {
	if proof.NotificationContact == nil {
		return iamv1.NotificationContactVerification{}, errors.New("IAM notification contact replacement intent is absent")
	}
	request := iamv1.StartNotificationContactReplacementRequest{
		StepUpID: proof.ID, ExpectedResourceVersion: proof.NotificationContact.ExpectedResourceVersion,
		Email: proof.NotificationContact.Email, RequestID: requestID,
	}
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/notification-contact/replacements", bearer,
		request, nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.NotificationContactVerification{}, err
	}
	defer clear(response.body)
	var result iamv1.NotificationContactVerification
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateNotificationContactVerification(result) != nil || result.State != "PENDING" ||
		result.Purpose != iamv1.NotificationContactReplacement || result.RequestID != requestID ||
		result.ExpectedResourceVersion != request.ExpectedResourceVersion || result.Email != request.Email {
		return iamv1.NotificationContactVerification{}, errors.New("IAM notification contact replacement start failed")
	}
	return result, nil
}

func (client *edgeClient) readNotificationContactVerification(
	ctx context.Context,
	bearer []byte,
	id string,
) (iamv1.NotificationContactVerification, error) {
	response, err := client.json(
		ctx, http.MethodGet, "/api/iam/v1/auth/notification-contact/verifications/"+id,
		bearer, nil, nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.NotificationContactVerification{}, err
	}
	defer clear(response.body)
	var result iamv1.NotificationContactVerification
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateNotificationContactVerification(result) != nil || result.ID != id {
		return iamv1.NotificationContactVerification{}, errors.New("IAM notification contact observation failed")
	}
	return result, nil
}

func (client *edgeClient) confirmNotificationContactVerification(
	ctx context.Context,
	bearer, code []byte,
	id, requestID string,
) (iamv1.NotificationContactVerification, error) {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/notification-contact/verifications/"+id+":confirm", bearer,
		confirmNotificationContactWire{Code: string(code), RequestID: requestID},
		nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.NotificationContactVerification{}, err
	}
	defer clear(response.body)
	var result iamv1.NotificationContactVerification
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateNotificationContactVerification(result) != nil || result.ID != id ||
		result.State != "VERIFIED" || result.CompletedAt == nil {
		return iamv1.NotificationContactVerification{}, errors.New("IAM notification contact confirmation failed")
	}
	return result, nil
}

func (client *edgeClient) notificationContact(
	ctx context.Context,
	bearer []byte,
) (iamv1.NotificationContact, error) {
	response, err := client.json(
		ctx, http.MethodGet, "/api/iam/v1/auth/notification-contact", bearer,
		nil, nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.NotificationContact{}, err
	}
	defer clear(response.body)
	var result iamv1.NotificationContact
	if response.header.Get("Cache-Control") != "no-store" || decodeOne(response.body, &result) != nil ||
		iamv1.ValidateNotificationContact(result) != nil {
		return iamv1.NotificationContact{}, errors.New("IAM notification contact response failed")
	}
	return result, nil
}

func (client *edgeClient) mutateIAM(ctx context.Context, path string, bearer []byte, body, destination any, status int) error {
	return client.writeIAM(ctx, http.MethodPost, path, bearer, body, destination, status)
}

func (client *edgeClient) writeIAM(
	ctx context.Context,
	method, path string,
	bearer []byte,
	body, destination any,
	status int,
) error {
	response, err := client.json(ctx, method, "/api/iam/v1"+path, bearer, body, nil, status)
	if err != nil {
		return err
	}
	defer clear(response.body)
	if destination != nil && decodeOne(response.body, destination) != nil {
		return errors.New("IAM mutation response failed")
	}
	return nil
}

func (client *edgeClient) policyAttachmentChange(
	ctx context.Context,
	bearer []byte,
	requestID string,
) (iamv1.PolicyAttachmentChange, error) {
	var result iamv1.PolicyAttachmentChange
	if _, err := client.get(ctx, "/api/iam/v1/policy-attachment-changes/by-request/"+requestID, bearer, &result); err != nil ||
		iamv1.ValidatePolicyAttachmentChange(result) != nil || result.RequestID != requestID {
		return iamv1.PolicyAttachmentChange{}, errors.New("IAM policy attachment change response failed")
	}
	return result, nil
}

func (client *edgeClient) createSecurityReport(
	ctx context.Context,
	bearer []byte,
	requestID string,
	wantStatus int,
	wantOutcome string,
) (iamv1.CreateAccountSecurityReportResponse, error) {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/account/security-reports", bearer,
		iamv1.CreateAccountSecurityReportRequest{
			FormatVersion: iamv1.SecurityReportFormatVersion,
			RequestID:     requestID,
		}, nil, wantStatus,
	)
	if err != nil {
		return iamv1.CreateAccountSecurityReportResponse{}, err
	}
	defer clear(response.body)
	var result iamv1.CreateAccountSecurityReportResponse
	if decodeOne(response.body, &result) != nil || iamv1.ValidateCreateAccountSecurityReportResponse(result) != nil ||
		result.Outcome != wantOutcome {
		return iamv1.CreateAccountSecurityReportResponse{}, errors.New("IAM security report creation response failed")
	}
	return result, nil
}

func (client *edgeClient) createAccessAnalyzer(
	ctx context.Context,
	bearer []byte,
) (iamv1.AccessAnalyzer, error) {
	age := iamv1.MinUnusedAccessAgeDays
	var result iamv1.AccessAnalyzer
	if err := client.mutateIAM(ctx, "/account/access-analyzers", bearer,
		iamv1.CreateAccessAnalyzerRequest{
			Type: iamv1.AccessAnalyzerUnusedAccess, UnusedAccessAgeDays: &age,
			RequestID: "phase1-create-access-analyzer",
		}, &result, http.StatusCreated); err != nil || iamv1.ValidateAccessAnalyzer(result) != nil ||
		result.UnusedAccessAgeDays != age || result.Disposition != (iamv1.AccessDispositionRule{
		Mode: iamv1.AccessDispositionReviewOnly,
	}) {
		return iamv1.AccessAnalyzer{}, errors.New("IAM access analyzer creation response failed")
	}
	return result, nil
}

func (client *edgeClient) setAccessAnalyzerDisposition(
	ctx context.Context,
	bearer []byte,
	analyzer iamv1.AccessAnalyzer,
) (iamv1.AccessAnalyzer, error) {
	want := iamv1.AccessDispositionRule{
		Mode: iamv1.AccessDispositionDisableAccessKeys, FindingDelayDays: iamv1.MinAccessDispositionDelayDays,
	}
	var result iamv1.AccessAnalyzer
	if err := client.mutateIAM(ctx, "/account/access-analyzers/"+string(analyzer.ID)+":set-disposition", bearer,
		iamv1.SetAccessDispositionRequest{
			Disposition: want, ResourceVersion: analyzer.ResourceVersion,
			RequestID: "phase1-set-access-disposition",
		}, &result, http.StatusOK); err != nil || iamv1.ValidateAccessAnalyzer(result) != nil ||
		result.ID != analyzer.ID || result.AccountID != analyzer.AccountID || result.Disposition != want ||
		result.ResourceVersion != analyzer.ResourceVersion+1 {
		return iamv1.AccessAnalyzer{}, errors.New("IAM access analyzer disposition response failed")
	}
	return result, nil
}

func (client *edgeClient) readAccessAnalyzer(
	ctx context.Context,
	bearer []byte,
	analyzerID iamv1.AccessAnalyzerID,
) (iamv1.AccessAnalyzer, error) {
	var result iamv1.AccessAnalyzerDetail
	if _, err := client.get(ctx, "/api/iam/v1/account/access-analyzers/"+string(analyzerID), bearer, &result); err != nil ||
		iamv1.ValidateAccessAnalyzerDetail(result) != nil || result.Analyzer.ID != analyzerID {
		return iamv1.AccessAnalyzer{}, errors.New("IAM access analyzer response failed")
	}
	return result.Analyzer, nil
}

func (client *edgeClient) listAccessFindings(
	ctx context.Context,
	bearer []byte,
	analyzerID iamv1.AccessAnalyzerID,
) (iamv1.AccessFindingList, error) {
	var result iamv1.AccessFindingList
	if _, err := client.get(ctx, "/api/iam/v1/account/access-analyzers/"+string(analyzerID)+"/findings", bearer, &result); err != nil ||
		iamv1.ValidateAccessFindingList(result) != nil || result.AnalyzerID != analyzerID {
		return iamv1.AccessFindingList{}, errors.New("IAM access finding directory response failed")
	}
	return result, nil
}

func (client *edgeClient) readSecurityReport(
	ctx context.Context,
	bearer []byte,
	reportID iamv1.SecurityReportID,
) (iamv1.AccountSecurityReport, error) {
	response, err := client.json(
		ctx, http.MethodGet, "/api/iam/v1/account/security-reports/"+string(reportID), bearer,
		nil, nil, http.StatusOK,
	)
	if err != nil {
		return iamv1.AccountSecurityReport{}, err
	}
	defer clear(response.body)
	var result iamv1.AccountSecurityReportDetail
	if decodeOne(response.body, &result) != nil || iamv1.ValidateAccountSecurityReportDetail(result) != nil ||
		result.Report.Metadata.ID != reportID {
		return iamv1.AccountSecurityReport{}, errors.New("IAM security report response failed")
	}
	return result.Report, nil
}

func (client *edgeClient) securityReportMissing(
	ctx context.Context,
	bearer []byte,
	reportID iamv1.SecurityReportID,
) error {
	response, err := client.json(
		ctx, http.MethodGet, "/api/iam/v1/account/security-reports/"+string(reportID), bearer,
		nil, nil, http.StatusNotFound,
	)
	clear(response.body)
	return err
}

func (client *edgeClient) downloadSecurityReport(
	ctx context.Context,
	bearer []byte,
	metadata iamv1.AccountSecurityReportMetadata,
) ([]byte, error) {
	request, err := http.NewRequestWithContext(
		ctx, http.MethodGet,
		client.endpoint+"/api/iam/v1/account/security-reports/"+string(metadata.ID)+"/content",
		nil,
	)
	if err != nil {
		return nil, errors.New("construct IAM security report download failed")
	}
	request.Header.Set("Authorization", "Bearer "+string(bearer))
	response, err := client.http.Do(request)
	if err != nil {
		return nil, errors.New("IAM security report download failed")
	}
	defer response.Body.Close()
	content, readErr := io.ReadAll(io.LimitReader(response.Body, iamv1.MaxSecurityReportCSVBytes+1))
	mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
	wantDisposition := `attachment; filename="matrix-iam-security-report-` + string(metadata.ID) + `.csv"`
	if readErr != nil || len(content) > iamv1.MaxSecurityReportCSVBytes || response.StatusCode != http.StatusOK ||
		mediaErr != nil || mediaType != "text/csv" || response.Header.Get("Content-Disposition") != wantDisposition ||
		response.Header.Get("Content-Encoding") != "" || containsAny(content, client.forbidden) ||
		iamv1.ValidateAccountSecurityReportCSV(metadata, content) != nil {
		clear(content)
		return nil, errors.New("IAM security report download response failed")
	}
	return content, nil
}

func (client *edgeClient) logout(ctx context.Context, bearer []byte) error {
	response, err := client.json(
		ctx, http.MethodPost, "/api/iam/v1/auth/logout", bearer,
		iamv1.LogoutRequest{RequestID: "phase1-logout"}, nil, http.StatusOK,
	)
	if err != nil {
		return err
	}
	defer clear(response.body)
	var result iamv1.LogoutResponse
	if decodeOne(response.body, &result) != nil || result.RevokedAt.IsZero() {
		return errors.New("IAM logout response failed")
	}
	return nil
}

func (client *edgeClient) createResource(
	ctx context.Context,
	path, idempotency string,
	bearer []byte,
	body any,
	action paasv1.OperationAction,
	target paasv1.ResourceRef,
) (paasv1.Operation, error) {
	response, err := client.json(
		ctx, http.MethodPost, path, bearer, body,
		map[string]string{"Idempotency-Key": idempotency}, http.StatusCreated,
	)
	if err != nil {
		return paasv1.Operation{}, err
	}
	defer clear(response.body)
	var operation paasv1.Operation
	if decodeOne(response.body, &operation) != nil || paasv1.ValidateOperation(operation) != nil ||
		operation.Action != action || operation.Target != target || operation.State != paasv1.OperationSucceeded ||
		response.header.Get("Operation-Location") == "" || response.header.Get("ETag") == "" {
		return paasv1.Operation{}, errors.New("PaaS resource creation response failed")
	}
	return operation, nil
}

func executionTargetLifecycleContract(
	action paasv1.OperationAction,
) (string, paasv1.ExecutionTargetDesiredState, paasv1.ExecutionTargetDesiredState, bool) {
	switch action {
	case paasv1.OperationDrainExecutionTarget:
		return "drain", paasv1.ExecutionTargetActive, paasv1.ExecutionTargetDraining, true
	case paasv1.OperationActivateExecutionTarget:
		return "activate", paasv1.ExecutionTargetDraining, paasv1.ExecutionTargetActive, true
	case paasv1.OperationRemoveExecutionTarget:
		return "remove", paasv1.ExecutionTargetDraining, paasv1.ExecutionTargetRemoved, true
	default:
		return "", "", "", false
	}
}

func (client *edgeClient) executionTarget(
	ctx context.Context,
	bearer []byte,
	targetID paasv1.ResourceID,
) (paasv1.ExecutionTarget, string, error) {
	var target paasv1.ExecutionTarget
	header, err := client.get(ctx, "/api/paas/v1/execution-targets/"+string(targetID), bearer, &target)
	etag := header.Get("ETag")
	if err != nil || paasv1.ValidateExecutionTarget(target) != nil || target.Metadata.ID != targetID ||
		etag != formatResourceVersion(target.Metadata.ResourceVersion) {
		return paasv1.ExecutionTarget{}, "", errors.New("PaaS ExecutionTarget read response failed")
	}
	return target, etag, nil
}

func (client *edgeClient) transitionExecutionTarget(
	ctx context.Context,
	bearer []byte,
	targetID paasv1.ResourceID,
	action paasv1.OperationAction,
	key string,
) (executionTargetTransitionResult, error) {
	segment, source, destination, ok := executionTargetLifecycleContract(action)
	if !ok {
		return executionTargetTransitionResult{}, errors.New("PaaS ExecutionTarget action failed")
	}
	before, ifMatch, err := client.executionTarget(ctx, bearer, targetID)
	if err != nil || before.Spec.DesiredState != source {
		return executionTargetTransitionResult{}, errors.New("PaaS ExecutionTarget source state failed")
	}
	path := "/api/paas/v1/execution-targets/" + string(targetID) + "/" + segment
	response, err := client.json(
		ctx, http.MethodPost, path, bearer, nil,
		map[string]string{"Idempotency-Key": key, "If-Match": ifMatch}, http.StatusOK,
	)
	if err != nil {
		return executionTargetTransitionResult{}, err
	}
	defer clear(response.body)
	var operation paasv1.Operation
	nextVersion := before.Metadata.ResourceVersion + 1
	if decodeOne(response.body, &operation) != nil || paasv1.ValidateOperation(operation) != nil ||
		operation.Action != action ||
		operation.Target != (paasv1.ResourceRef{Kind: "ExecutionTarget", ID: targetID}) ||
		operation.State != paasv1.OperationSucceeded ||
		response.header.Get("ETag") != formatResourceVersion(nextVersion) ||
		response.header.Get("Location") != "/v1/execution-targets/"+string(targetID) ||
		response.header.Get("Operation-Location") != "/v1/platform/operations/"+string(operation.ID) {
		return executionTargetTransitionResult{}, errors.New("PaaS ExecutionTarget transition response failed")
	}
	var stored paasv1.Operation
	if _, err = client.get(ctx, "/api/paas/v1/platform/operations/"+string(operation.ID), bearer, &stored); err != nil || !reflect.DeepEqual(stored, operation) {
		return executionTargetTransitionResult{}, errors.New("PaaS ExecutionTarget Operation failed")
	}
	after, _, err := client.executionTarget(ctx, bearer, targetID)
	if err != nil || after.Spec.DesiredState != destination || after.Metadata.ResourceVersion < nextVersion {
		return executionTargetTransitionResult{}, errors.New("PaaS ExecutionTarget result failed")
	}
	return executionTargetTransitionResult{
		Before: before, After: after, Operation: operation,
		Action: action, Path: path, Key: key, IfMatch: ifMatch,
	}, nil
}

func (client *edgeClient) replayExecutionTargetTransition(
	ctx context.Context,
	bearer []byte,
	transition executionTargetTransitionResult,
) error {
	response, err := client.json(
		ctx, http.MethodPost, transition.Path, bearer, nil,
		map[string]string{"Idempotency-Key": transition.Key, "If-Match": transition.IfMatch}, http.StatusOK,
	)
	if err != nil {
		return err
	}
	defer clear(response.body)
	var operation paasv1.Operation
	if decodeOne(response.body, &operation) != nil || !reflect.DeepEqual(operation, transition.Operation) ||
		response.header.Get("Location") != "/v1/execution-targets/"+string(transition.Before.Metadata.ID) ||
		response.header.Get("Operation-Location") != "/v1/platform/operations/"+string(operation.ID) {
		return errors.New("PaaS ExecutionTarget replay response failed")
	}
	version, err := strconv.ParseUint(strings.Trim(response.header.Get("ETag"), `"`), 10, 64)
	if err != nil || response.header.Get("ETag") != formatResourceVersion(version) ||
		version < transition.Before.Metadata.ResourceVersion+1 {
		return errors.New("PaaS ExecutionTarget replay ETag failed")
	}
	return nil
}

func (client *edgeClient) rejectExecutionTargetTransition(
	ctx context.Context,
	bearer []byte,
	targetID paasv1.ResourceID,
	action paasv1.OperationAction,
	key, ifMatch string,
	expectedCode paasv1.ErrorCode,
) (paasv1.Problem, error) {
	segment, _, _, ok := executionTargetLifecycleContract(action)
	if !ok {
		return paasv1.Problem{}, errors.New("PaaS ExecutionTarget rejected action failed")
	}
	response, err := client.json(
		ctx, http.MethodPost, "/api/paas/v1/execution-targets/"+string(targetID)+"/"+segment,
		bearer, nil, map[string]string{"Idempotency-Key": key, "If-Match": ifMatch},
		http.StatusConflict,
	)
	if err != nil {
		return paasv1.Problem{}, err
	}
	defer clear(response.body)
	var problem paasv1.Problem
	if decodeOne(response.body, &problem) != nil || paasv1.ValidateProblem(problem) != nil ||
		problem.Status != http.StatusConflict || problem.Code != expectedCode ||
		response.header.Get("ETag") != "" || response.header.Get("Operation-Location") != "" {
		return paasv1.Problem{}, errors.New("PaaS ExecutionTarget rejection response failed")
	}
	return problem, nil
}

func (client *edgeClient) mutateDeployment(
	ctx context.Context,
	method, path, idempotency, ifMatch string,
	bearer []byte,
	body any,
	action paasv1.OperationAction,
	deploymentID paasv1.ResourceID,
) (paasv1.Operation, error) {
	headers := map[string]string{"Idempotency-Key": idempotency}
	if ifMatch != "" {
		headers["If-Match"] = ifMatch
	}
	response, err := client.json(
		ctx, method, path, bearer, body, headers, http.StatusAccepted, http.StatusOK,
	)
	if err != nil {
		return paasv1.Operation{}, err
	}
	defer clear(response.body)
	var operation paasv1.Operation
	if decodeOne(response.body, &operation) != nil || paasv1.ValidateOperation(operation) != nil ||
		operation.Action != action || operation.Target != (paasv1.ResourceRef{Kind: "Deployment", ID: deploymentID}) ||
		(response.status == http.StatusAccepted && operation.State != paasv1.OperationAccepted) ||
		response.header.Get("Operation-Location") == "" || response.header.Get("ETag") == "" {
		return paasv1.Operation{}, errors.New("PaaS Deployment mutation response failed")
	}
	return operation, nil
}

func (client *edgeClient) get(
	ctx context.Context,
	path string,
	bearer []byte,
	destination any,
) (http.Header, error) {
	response, err := client.json(ctx, http.MethodGet, path, bearer, nil, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	defer clear(response.body)
	if decodeOne(response.body, destination) != nil {
		return nil, errors.New("resource read response failed")
	}
	return response.header, nil
}

func (client *edgeClient) installedProducts(
	ctx context.Context,
	bearer []byte,
) (installationv1.InstalledProductList, error) {
	response, err := client.json(
		ctx, http.MethodGet, "/api/platform/v1/installed-products", bearer, nil, nil, http.StatusOK,
	)
	defer clear(response.body)
	if err != nil {
		switch response.status {
		case http.StatusUnauthorized:
			return installationv1.InstalledProductList{}, fail("installed-product-authentication")
		case http.StatusForbidden:
			return installationv1.InstalledProductList{}, fail("installed-product-authorization")
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return installationv1.InstalledProductList{}, fail("installed-product-unavailable")
		default:
			return installationv1.InstalledProductList{}, fail("installed-product-response")
		}
	}
	var products installationv1.InstalledProductList
	if decodeOne(response.body, &products) != nil || installationv1.ValidateInstalledProductList(products) != nil {
		return installationv1.InstalledProductList{}, fail("installed-product-response")
	}
	return products, nil
}

func (client *edgeClient) waitOperation(
	ctx context.Context,
	bearer []byte,
	id paasv1.OperationID,
) (paasv1.Operation, error) {
	poll, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for poll.Err() == nil {
		var operation paasv1.Operation
		_, err := client.get(poll, "/api/paas/v1/operations/"+string(id), bearer, &operation)
		if err == nil && paasv1.ValidateOperation(operation) == nil {
			switch operation.State {
			case paasv1.OperationSucceeded:
				return operation, nil
			case paasv1.OperationFailed, paasv1.OperationCancelled, paasv1.OperationManualIntervention:
				return paasv1.Operation{}, errors.New("PaaS Operation failed")
			}
		}
		if !waitPoll(poll, 200*time.Millisecond) {
			break
		}
	}
	return paasv1.Operation{}, errors.New("PaaS Operation did not complete")
}

func (client *edgeClient) waitDeployment(
	ctx context.Context,
	bearer []byte,
	id paasv1.ResourceID,
	generation uint64,
	phase paasv1.DeploymentPhase,
) (paasv1.Deployment, error) {
	poll, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for poll.Err() == nil {
		var deployment paasv1.Deployment
		_, err := client.get(poll, "/api/paas/v1/deployments/"+string(id), bearer, &deployment)
		if err == nil && paasv1.ValidateDeployment(deployment) == nil {
			if deployment.Generation == generation && deployment.Status.ObservedGeneration == generation &&
				deployment.Status.Phase == phase {
				return deployment, nil
			}
			if deployment.Status.Phase == paasv1.DeploymentFailed {
				return paasv1.Deployment{}, errors.New("PaaS Deployment failed")
			}
		}
		if !waitPoll(poll, 200*time.Millisecond) {
			break
		}
	}
	return paasv1.Deployment{}, errors.New("PaaS Deployment did not converge")
}

func waitPoll(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (client *edgeClient) queryAudit(
	ctx context.Context,
	bearer []byte,
	request auditv1.QueryRecordsRequest,
	tenantID iamv1.AccountID,
	installationID string,
) (auditv1.RecordPage, error) {
	path := "/api/audit/v1/records:query"
	if installationID != "" {
		path = "/api/audit/v1/platform/records:query"
	}
	response, err := client.json(
		ctx, http.MethodPost, path, bearer, request, nil, http.StatusOK,
	)
	if err != nil {
		category := auditFailureCategory(err)
		if category != "audit-query" {
			return auditv1.RecordPage{}, fail(category)
		}
		switch response.status {
		case http.StatusUnauthorized:
			category = "audit-authentication"
		case http.StatusForbidden:
			category = "audit-authorization"
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			category = "audit-unavailable"
		case 0:
			category = "audit-transport"
		default:
			category = "audit-response-status"
		}
		return auditv1.RecordPage{}, fail(category)
	}
	defer clear(response.body)
	var page auditv1.RecordPage
	if decodeOne(response.body, &page) != nil || auditv1.ValidateRecordPage(page) != nil ||
		string(page.TenantID) != string(tenantID) || page.InstallationID != installationID {
		return auditv1.RecordPage{}, fail("audit-response-contract")
	}
	return page, nil
}

func (client *edgeClient) allAuditRecords(
	ctx context.Context,
	bearer []byte,
	tenantID iamv1.AccountID,
	installationID string,
) ([]auditv1.AuditRecord, error) {
	request := auditv1.QueryRecordsRequest{PageSize: auditv1.MaxPageSize}
	var records []auditv1.AuditRecord
	for pageNumber := 0; pageNumber < maximumAuditAcceptancePages; pageNumber++ {
		page, err := client.queryAudit(ctx, bearer, request, tenantID, installationID)
		if err != nil {
			return nil, err
		}
		records = append(records, page.Records...)
		if page.NextCursor == "" {
			return records, nil
		}
		request.Cursor = page.NextCursor
	}
	return nil, fail("audit-page-bound")
}

func (client *edgeClient) waitAuditActions(
	ctx context.Context,
	bearer []byte,
	tenantID iamv1.AccountID,
	want map[auditv1.Action]string,
) ([]auditv1.AuditRecord, error) {
	poll, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	var observed []auditv1.AuditRecord
	lastFailure := fail("audit-observation-deadline")
	for poll.Err() == nil {
		records, err := client.allAuditRecords(poll, bearer, tenantID, "")
		if err == nil {
			observed = records
			lastFailure = fail("audit-actions-missing")
			remaining := make(map[auditv1.Action]string, len(want))
			for action, target := range want {
				remaining[action] = target
			}
			for _, record := range records {
				target, found := remaining[record.Event.Action]
				if found && (target == "" || record.Event.Target.ID == target) {
					delete(remaining, record.Event.Action)
				}
			}
			if len(remaining) == 0 {
				return records, nil
			}
		} else if poll.Err() == nil {
			lastFailure = err
			if !retryableAuditFailure(err) {
				return observed, err
			}
		}
		if !waitPoll(poll, 250*time.Millisecond) {
			break
		}
	}
	return observed, lastFailure
}

// Only transport and availability faults can clear while observing the
// same session. A rejected authority, invalid page or leak stops the gate.
func retryableAuditFailure(err error) bool {
	category := auditFailureCategory(err)
	return category == "audit-unavailable" || category == "audit-transport"
}

func auditFailureCategory(err error) string {
	var diagnostic *safeError
	if errors.As(err, &diagnostic) {
		switch diagnostic.step {
		case "http-response-read", "http-response-limit", "http-response-contract",
			"http-response-sensitive-match", "http-response-short-code-match",
			"audit-authentication", "audit-authorization", "audit-unavailable", "audit-transport",
			"audit-response-status", "audit-response-contract", "audit-page-bound",
			"audit-actions-missing", "audit-observation-deadline":
			return diagnostic.step
		}
	}
	return "audit-query"
}

func (client *edgeClient) verifyAuditChain(
	ctx context.Context,
	bearer []byte,
	tenantID iamv1.AccountID,
	installationID string,
) (auditv1.ChainVerification, error) {
	path := "/api/audit/v1/integrity:verify"
	if installationID != "" {
		path = "/api/audit/v1/platform/integrity:verify"
	}
	response, err := client.json(
		ctx, http.MethodPost, path, bearer,
		auditv1.VerifyChainRequest{FromSequence: 1, MaximumRecords: auditv1.MaxVerifyRecords},
		nil, http.StatusOK,
	)
	if err != nil {
		return auditv1.ChainVerification{}, err
	}
	defer clear(response.body)
	var result auditv1.ChainVerification
	if decodeOne(response.body, &result) != nil || auditv1.ValidateChainVerification(result) != nil ||
		string(result.TenantID) != string(tenantID) || result.InstallationID != installationID || result.State != auditv1.VerificationVerified ||
		!result.Complete || result.RecordCount == 0 {
		return auditv1.ChainVerification{}, errors.New("Audit chain verification failed")
	}
	return result, nil
}

func auditRecordHashes(records []auditv1.AuditRecord) map[string]struct{} {
	result := make(map[string]struct{}, len(records))
	for _, record := range records {
		result[record.RecordHash] = struct{}{}
	}
	return result
}

func containsAuditHistory(records []auditv1.AuditRecord, baseline map[string]struct{}) bool {
	observed := auditRecordHashes(records)
	for hash := range baseline {
		if _, found := observed[hash]; !found {
			return false
		}
	}
	return true
}

func fixedDigest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return "sha256:" + hex.EncodeToString(digest[:])
}

func randomPassword(entropy io.Reader) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := io.ReadFull(entropy, random); err != nil {
		clear(random)
		return nil, err
	}
	password := []byte("mxp1." + base64.RawURLEncoding.EncodeToString(random) + "-Aa1!")
	clear(random)
	return password, nil
}

func generationText(value uint64) string { return strconv.FormatUint(value, 10) }

func isQuotedResourceVersion(header http.Header, value uint64) bool {
	return header.Get("ETag") == "\""+strconv.FormatUint(value, 10)+"\""
}

func scanAuditForConfigurationValues(records []auditv1.AuditRecord, values ...string) bool {
	encoded, err := json.Marshal(records)
	if err != nil {
		return false
	}
	defer clear(encoded)
	for _, value := range values {
		if strings.Contains(string(encoded), value) {
			return false
		}
	}
	return true
}
