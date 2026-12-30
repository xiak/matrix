package gitlab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	devops "github.com/xiak/matrix/api/devops/v1"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/domain"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/checkreporting"
	"github.com/xiak/matrix/app/service/devops/internal/delivery/usecase/runlifecycle"
)

type CheckReporter struct {
	credentials CredentialResolver
	trust       TrustResolver
}

func NewCheckReporter(credentials CredentialResolver, trust TrustResolver) (*CheckReporter, error) {
	if credentials == nil || trust == nil {
		return nil, errors.New("GitLab report resolvers are required")
	}
	return &CheckReporter{credentials, trust}, nil
}

func (*CheckReporter) ID() devops.ResourceID { return devops.GitLabAdapterID }

type statusRequest struct {
	Name        string `json:"name"`
	State       string `json:"state"`
	Ref         string `json:"ref"`
	Description string `json:"description"`
}

type statusResponse struct {
	ID           uint64 `json:"id"`
	SHA          string `json:"sha"`
	Ref          string `json:"ref"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	Description  string `json:"description"`
	TargetURL    string `json:"target_url"`
	AllowFailure *bool  `json:"allow_failure"`
	Author       struct {
		ID int64 `json:"id"`
	} `json:"author"`
}

type publication struct {
	*session
	project, sha string
	author       int64
	request      statusRequest
}

func (p publication) matches(s statusResponse) bool {
	return s.ID > 0 && s.ID <= devops.MaximumContractInteger && s.SHA == p.sha && s.Ref == p.request.Ref && s.Author.ID == p.author &&
		s.AllowFailure != nil && !*s.AllowFailure && s.TargetURL == "" && s.Name == p.request.Name && s.Status == p.request.State && s.Description == p.request.Description
}

func (r *CheckReporter) prepare(ctx context.Context, c checkreporting.Command) (publication, error) {
	unavailable := checkreporting.ErrReportUnavailable
	spec := c.BindingRevision.Spec
	name, err := checkreporting.CheckContext(c)
	if err != nil || r == nil || ctx == nil || c.Connection.Status.Health != devops.SourceConnectionReady || !devops.RepositoryMatchesSource(r.ID(), spec) {
		return publication{}, unavailable
	}
	state, description, err := checkreporting.CheckOutcome(c)
	if err != nil {
		return publication{}, unavailable
	}
	s, _ := openService(ctx, c.Connection, r.credentials, r.trust, spec.ExternalRepositoryID)
	if s == nil {
		return publication{}, unavailable
	}
	var user struct {
		ID    int64  `json:"id"`
		State string `json:"state"`
	}
	if status, _ := s.get(ctx, "user", &user, 0); status != domain.SourceReadable || user.ID <= 0 || user.State != "active" {
		s.close()
		return publication{}, unavailable
	}
	change := c.Lease.Run.Input.Change
	live, branch, status := s.mergeRequest(ctx, spec, change.Number, 30)
	if status != domain.SourceReadable || live != change {
		s.close()
		if status == domain.SourceChanged || status == domain.SourceReadable {
			return publication{}, checkreporting.ErrReportConflict
		}
		return publication{}, unavailable
	}
	result := "failed"
	if state == checkreporting.CheckSuccess {
		result = "success"
	}
	return publication{s, "projects/" + string(spec.ExternalRepositoryID), change.HeadCommit, user.ID, statusRequest{name, result, branch, description}}, nil
}

// An interrupted POST can have succeeded. Only Observe may resolve that
// ambiguity. In particular, never send the same POST to a redirected URL.
func (r *CheckReporter) Create(ctx context.Context, c checkreporting.Command) (checkreporting.Receipt, error) {
	var none checkreporting.Receipt
	if c.Lease.Mode != runlifecycle.ClaimExecute {
		return none, checkreporting.ErrReportUnavailable
	}
	p, err := r.prepare(ctx, c)
	if err != nil {
		return none, err
	}
	defer p.close()
	id, err := p.publish(ctx)
	if err != nil {
		return none, err
	}
	return checkreporting.NewReceipt(c, id)
}

func (p publication) publish(ctx context.Context) (uint64, error) {
	content, err := json.Marshal(p.request)
	if err != nil {
		return 0, checkreporting.ErrReportUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.origin+"/api/v4/"+p.project+"/statuses/"+p.sha, bytes.NewReader(content))
	if err != nil {
		return 0, checkreporting.ErrReportUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("PRIVATE-TOKEN", string(p.credential.Current))
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, checkreporting.ErrOutcomeUnknown
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusUnprocessableEntity:
		return 0, checkreporting.ErrReportUnavailable
	case http.StatusCreated:
	default:
		return 0, checkreporting.ErrOutcomeUnknown
	}
	var result statusResponse
	if !readJSON(resp, &result) || !p.matches(result) {
		return 0, checkreporting.ErrOutcomeUnknown
	}
	return result.ID, nil
}

func (r *CheckReporter) Observe(ctx context.Context, c checkreporting.Command) (checkreporting.Receipt, bool, error) {
	var none checkreporting.Receipt
	if c.Lease.Mode != runlifecycle.ClaimObserve {
		return none, false, checkreporting.ErrReportUnavailable
	}
	p, err := r.prepare(ctx, c)
	if err != nil {
		return none, false, err
	}
	defer p.close()
	id, found, err := p.lookup(ctx)
	if err != nil || !found {
		return none, false, err
	}
	receipt, err := checkreporting.NewReceipt(c, id)
	return receipt, err == nil, err
}

func (p publication) lookup(ctx context.Context) (uint64, bool, error) {
	query := url.Values{"all": {"true"}, "name": {p.request.Name}, "ref": {p.request.Ref}, "page": {"1"}, "per_page": {strconv.Itoa(devops.RepositoryDiscoveryPageSize)}}
	var results []statusResponse
	status, more := p.get(ctx, p.project+"/repository/commits/"+p.sha+"/statuses?"+query.Encode(), &results, 1)
	if status != domain.SourceReadable || results == nil || more || len(results) > devops.RepositoryDiscoveryPageSize {
		return 0, false, checkreporting.ErrOutcomeUnknown
	}
	if len(results) == 0 {
		return 0, false, nil
	}
	if len(results) != 1 || !p.matches(results[0]) {
		return 0, false, checkreporting.ErrReportConflict
	}
	return results[0].ID, true, nil
}
