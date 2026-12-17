// Package authority projects only exact, currently authorized references.
// It never infers absence from a partial or permission-filtered list page.
package authority

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"

	iam "github.com/xiak/matrix/api/iam/v1"
	managed "github.com/xiak/matrix/api/managedservice/v1"
	"github.com/xiak/matrix/app/service/paas/internal/composition/domain"
	"github.com/xiak/matrix/app/service/paas/internal/composition/usecase"
	"github.com/xiak/matrix/app/service/paas/internal/managedservice/port"
	product "github.com/xiak/matrix/app/service/paas/internal/managedservice/usecase"
)

type Sources struct {
	IAM      port.Authorizer
	Products *product.Service
	Hosting  http.Handler
}
type Current struct {
	Sources
	credential, remote string
	identity           port.Authorization
}

func (s Sources) Resolve(ctx context.Context, credential, remote string) (*Current, usecase.Scope, error) {
	c := &Current{Sources: s, credential: credential, remote: remote}
	a, err := c.authorize(ctx, port.AuthorizeRegionRead, port.ResourceRegion, "local-primary")
	if err != nil || a.Subject.Type != port.SubjectUser {
		return nil, usecase.Scope{}, domain.Unavailable
	}
	c.identity = a
	return c, usecase.Scope{Account: a.TenantID, Principal: a.Subject.ID, Decision: a.DecisionID}, nil
}
func (c *Current) authorize(ctx context.Context, action iam.Action, kind iam.ResourceKind, id string) (port.Authorization, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return port.Authorization{}, err
	}
	req := port.AuthorizationRequest{Credential: c.credential, Action: action, Resource: port.ResourceReference{Kind: kind, ID: id}, ResourceMode: iam.AuthorizationResourceInstance, RequestID: fmt.Sprintf("composition-%x", nonce)}
	a, err := c.IAM.Authorize(ctx, req)
	if err != nil || port.ValidateAuthorizationForRequest(a, req) != nil || c.identity.TenantID != "" && (a.TenantID != c.identity.TenantID || !a.Subject.Equal(c.identity.Subject)) {
		return port.Authorization{}, domain.Unavailable
	}
	return a, nil
}
func (c *Current) Resource(ctx context.Context, id string) (domain.Instance, error) {
	a, err := c.authorize(ctx, port.AuthorizeInstallationRead, port.ResourceServiceInstallation, id)
	if err != nil {
		return domain.Instance{}, err
	}
	if _, err = c.authorize(ctx, port.AuthorizeInstallationUse, port.ResourceServiceInstallation, id); err != nil {
		return domain.Instance{}, err
	}
	i, err := c.Products.GetServiceInstallation(ctx, a, id)
	if err != nil || i.ID != id {
		return domain.Instance{}, domain.Unavailable
	}
	return domain.Instance{ID: i.ID, Offering: i.OfferingID, Version: int64(i.ResourceVersion), Engine: i.EngineVersion, Region: i.RegionID, Ready: i.Phase == managed.InstallationReady}, nil
}

func (c *Current) Read(ctx context.Context, d domain.Design) (domain.Snapshot, error) {
	a := c.identity
	s := domain.Snapshot{Account: a.TenantID, Principal: a.Subject.ID, Offerings: map[string]domain.Offering{}, Instances: map[string]domain.Instance{}, Deployments: map[string]domain.Deployment{}}
	if d.Region != "local-primary" {
		return s, domain.Unavailable
	}
	r, err := c.Products.GetRegion(ctx, a, d.Region)
	if err != nil {
		return s, domain.Unavailable
	}
	if r.State == managed.RegionReady && r.InspectedAt != nil {
		s.Capacity = &domain.Capacity{CPU: uint64(r.Capacity.CPUMillicores), Memory: uint64(r.Capacity.MemoryMiB), Storage: uint64(r.Capacity.StorageGiB)}
	}
	offers := map[string]managed.ServiceOffering{}
	for _, n := range d.Nodes {
		switch n.Source {
		case "NEW":
			o, ok := offers[n.Offering]
			if !ok {
				auth, err := c.authorize(ctx, port.AuthorizeOfferingRead, port.ResourceServiceOffering, n.Offering)
				if err != nil {
					return s, err
				}
				o, err = c.Products.GetOffering(ctx, auth, n.Offering)
				if errors.Is(err, product.ErrNotFound) {
					continue
				}
				if err != nil || o.ID != n.Offering {
					return s, domain.Unavailable
				}
				offers[n.Offering] = o
			}
			offer := domain.Offering{Version: o.EngineVersion, Contract: o.Service.ContentDigest, Open: o.State == managed.OfferingAvailable}
			for _, shape := range o.QuotaShapes {
				if shape.ID == n.Shape {
					offer.Shape = &domain.Capacity{CPU: uint64(shape.CPUMillicores), Memory: uint64(shape.MemoryMiB), Storage: uint64(shape.StorageGiB)}
				}
			}
			s.Offerings[n.Key] = offer
		case "REUSE":
			i, err := c.Resource(ctx, n.Resource)
			if err != nil {
				return s, err
			}
			s.Instances[n.Key] = i
		case "CUSTOMER":
			if n.Hosting != nil {
				dep, err := c.deployment(ctx, n)
				if err != nil {
					return s, err
				}
				s.Deployments[n.Key] = dep
			}
		}
	}
	return s, nil
}
