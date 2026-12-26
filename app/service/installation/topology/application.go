package topology

import (
	"encoding/json"
	"errors"
	"path"
	"strings"

	"github.com/xiak/matrix/app/service/installation/internal/layout"
	"github.com/xiak/matrix/app/service/installation/release"
)

// ApplicationProject is the installation-owned execution boundary of a
// signed application. Database and network ownership survive a version change.
type ApplicationProject struct {
	Root, Component, ProjectName string
}

func Application(installationID string, id release.ProductID) (ApplicationProject, error) {
	var p ApplicationProject
	switch id {
	case release.ProductApplicationPaaS:
		p.Root, p.Component = layout.HostingRoot, "paas"
	case release.ProductDevOps:
		p.Root, p.Component = layout.DevOpsRoot, "devops"
	default:
		return p, errors.New("unknown application package")
	}
	p.ProjectName = "mx-" + p.Component + "-" + strings.TrimPrefix(installationID, "mxi-")
	return p, nil
}

func (p ApplicationProject) Database() string { return p.Component + "-db" }
func (p ApplicationProject) Clients() []string {
	return []string{p.Component + "-api", p.Component + "-audit-dispatcher"}
}

func CompileApplication(host release.Manifest, options Options, bundle release.VerifiedBundle, closed bool) (Result, error) {
	m := bundle.Manifest
	if host.Kind != release.ControlPlaneManifestKind || !SupportsApplicationGateway(host) || validateOptions(options) != nil ||
		release.ValidateServiceManifest(m) != nil {
		return Result{}, errors.New("invalid application or host")
	}
	p, err := Application(options.InstallationID, m.Products[0].ID)
	if err != nil {
		return Result{}, err
	}
	images := map[string]string{}
	for _, img := range host.Images {
		if img.Component == "postgres" {
			images["postgres"] = img.RuntimeReference()
		}
	}
	for _, img := range m.Images {
		if img.Component == p.Component {
			images[p.Component] = img.RuntimeReference()
		}
	}
	if images["postgres"] == "" || images[p.Component] == "" {
		return Result{}, errors.New("missing application image")
	}
	options.Root = path.Join(options.Root, p.Root)
	components := compileServices(m, images, options, currentProfile)
	owner := func(role string) map[string]string {
		return productLabels(options.InstallationID, ownershipLabels(options.InstallationID, p.ProjectName, role))
	}
	db := components["postgres"]
	db.Labels = owner(p.Database())
	services := map[string]serviceConfig{p.Database(): db}
	networks := map[string]any{
		"control":  networkConfig{Internal: true, Labels: owner("network-control")},
		"platform": map[string]any{"external": true, "name": "matrix-" + strings.TrimPrefix(options.InstallationID, "mxi-") + "_control"},
	}
	for role, service := range components {
		if !strings.HasPrefix(role, p.Component+"-") || role == "paas-ui" {
			continue
		}
		service.Labels = productLabels(options.InstallationID, service.Labels)
		service.Labels["com.xiak.matrix.package"] = bundle.ManifestSHA256
		for _, network := range service.Networks {
			if network != "control" {
				networks[network] = networkConfig{Labels: owner("network-" + network)}
			}
		}
		if role == p.Component+"-api" || role == p.Component+"-audit-dispatcher" {
			service.Networks = append(service.Networks, "platform")
		}
		if role == p.Component+"-api" && closed {
			service.Environment["MATRIX_PRODUCT_SALES_CLOSED"] = "true"
		}
		if role == "paas-worker" {
			for i, mount := range service.Volumes {
				if mount.Target == "/run/matrix/artifact-catalog.json" {
					service.Volumes[i].Source = path.Join(options.Root, "config", m.Release.ID, "artifact-catalog.json")
				}
			}
		}
		if dep, ok := service.DependsOn["postgres"]; ok {
			delete(service.DependsOn, "postgres")
			service.DependsOn[p.Database()] = dep
		}
		delete(service.DependsOn, "iam")
		delete(service.DependsOn, "audit")
		services[role] = service
	}
	data, err := json.Marshal(map[string]any{"name": p.ProjectName, "services": services, "networks": networks})
	return Result{ProjectName: p.ProjectName, ComposeJSON: data}, err
}
