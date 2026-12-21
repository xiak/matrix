package main

import (
	"context"

	paas "github.com/xiak/matrix/api/paas/v1"
)

// hostingAPI uses the installation's public, tenant-scoped northbound API.
// All credentials stay in the private operator directory.
type hostingAPI struct {
	client operator
	grant  request
}

func (a hostingAPI) Deployment(ctx context.Context, id paas.ResourceID) (paas.Deployment, error) {
	var d paas.Deployment
	err := a.client.call(ctx, a.grant, "deployments/"+string(id), nil, &d, true, 0, "")
	return d, err
}

func (a hostingAPI) Revision(ctx context.Context, id paas.ResourceID) (paas.ApplicationRevision, error) {
	var v paas.ApplicationRevision
	err := a.client.call(ctx, a.grant, "application-revisions/"+string(id), nil, &v, true, 0, "")
	return v, err
}

func (a hostingAPI) Operation(ctx context.Context, id paas.OperationID) (paas.Operation, error) {
	var op paas.Operation
	err := a.client.call(ctx, a.grant, "operations/"+string(id), nil, &op, true, 0, "")
	return op, err
}

func (a hostingAPI) Release(ctx context.Context, id paas.ResourceID, req paas.ReleaseArtifactRequest, version uint64, key string) (paas.Operation, error) {
	var op paas.Operation
	err := a.client.call(ctx, a.grant, "deployments/"+string(id)+"/release-artifact", req, &op, true, version, key)
	return op, err
}

func (a hostingAPI) Rollback(ctx context.Context, id paas.ResourceID, req paas.RollbackDeploymentRequest, version uint64, key string) (paas.Operation, error) {
	var op paas.Operation
	err := a.client.call(ctx, a.grant, "deployments/"+string(id)+"/rollback", req, &op, true, version, key)
	return op, err
}
