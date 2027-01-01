package authority

import (
	"cmp"
	"slices"
	"sync"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

const managedServiceInstallationReaderTemplateID iamv1.ServiceRoleTemplateID = "managedservice.installation-reader"
const paasDeploymentDeliveryObserverTemplateID iamv1.ServiceRoleTemplateID = "paas.deployment-delivery-observer"
const paasDeploymentDeliveryRollbackTemplateID iamv1.ServiceRoleTemplateID = "paas.deployment-delivery-rollback"
const paasDeploymentDeliveryReleaseTemplateID iamv1.ServiceRoleTemplateID = "paas.deployment-delivery-release"
const devOpsRouteBuildClaimTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-build-claim"
const devOpsRouteBuildReceiptTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-build-receipt"
const devOpsRoutePublicationReadTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-publication-read"
const devOpsRoutePublicationWriteTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-publication-write"
const devOpsRouteHostingObserverTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-hosting-observer"
const devOpsRouteHostingRollbackTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-hosting-rollback"
const devOpsRouteHostingReleaseTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-hosting-release"
const devOpsRouteHeartbeatTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-heartbeat"
const devOpsRouteObserverTemplateID iamv1.ServiceRoleTemplateID = "devops.delivery-route-observer"
const devOpsPoolClaimTemplateID iamv1.ServiceRoleTemplateID = "devops.executor-pool-claim"
const devOpsPoolReceiptTemplateID iamv1.ServiceRoleTemplateID = "devops.executor-pool-receipt"
const devOpsPoolHeartbeatTemplateID iamv1.ServiceRoleTemplateID = "devops.executor-pool-heartbeat"
const devOpsPoolObserverTemplateID iamv1.ServiceRoleTemplateID = "devops.executor-pool-observer"

// Advancing this Profile requires a new immutable template version.
const managedServiceInstallationReaderCurrentProfileRevision uint64 = 8

// Published template versions 1 and 2 bind Profiles 4 and 7 respectively.
// Their bytes remain fixed when the current product Profile advances.
var managedServiceInstallationReaderHistoricalProfileRevisions = []uint64{4, 7}

// BuiltInServiceRoleTemplates returns only templates owned by this executable.
// Additional signed product templates are migration data and must be resolved
// from IAM storage rather than from product-name branches in this package.
func BuiltInServiceRoleTemplates() ([]iamv1.ServiceRoleTemplate, error) {
	archive, err := BuiltInServiceRoleTemplateArchive()
	if err != nil {
		return nil, err
	}
	// Only the newest version of each immutable family is offered for consent.
	heads := make(map[iamv1.ServiceRoleTemplateID]iamv1.ServiceRoleTemplate)
	for _, template := range archive {
		if template.Version > heads[template.ID].Version {
			heads[template.ID] = template
		}
	}
	result := make([]iamv1.ServiceRoleTemplate, 0, len(heads))
	for _, head := range heads {
		result = append(result, head)
	}
	slices.SortFunc(result, func(a, b iamv1.ServiceRoleTemplate) int { return cmp.Compare(a.ID, b.ID) })
	if len(result) != iamv1.MaxServiceRoleTemplateListItems-iamv1.MaxProductServiceRoleTemplates || iamv1.ValidateServiceRoleTemplateList(iamv1.ServiceRoleTemplateList{
		APIVersion: iamv1.APIVersion, Kind: "ServiceRoleTemplateList", Items: result,
	}) != nil {
		return nil, ErrInvalidPolicyState
	}
	return cloneServiceRoleTemplates(result), nil
}

// BuiltInServiceRoleTemplateArchive returns every still-supported immutable
// built-in template version. Migration seeds consume the archive; the public
// directory above exposes only its current head so new consent cannot silently
// select a historical permission ceiling.
func BuiltInServiceRoleTemplateArchive() ([]iamv1.ServiceRoleTemplate, error) {
	archive, err := compiledServiceRoleTemplates()
	if err != nil {
		return nil, err
	}
	return cloneServiceRoleTemplates(archive), nil
}

// Resolving retained versions on a fresh installation may consult the archive
// once per reference. Only the executable's immutable declarations are shared.
// Tenant bindings, signed product templates and decisions stay transaction-local.
var compiledServiceRoleTemplates = sync.OnceValues(func() ([]iamv1.ServiceRoleTemplate, error) {
	policies, profiles, err := builtInServiceRolePolicyVersions()
	if err != nil || len(policies) != 3 || len(profiles) != 3 {
		return nil, ErrInvalidPolicyState
	}
	result := make([]iamv1.ServiceRoleTemplate, 0, len(policies))
	for index, ceiling := range policies {
		spec := iamv1.ServiceRoleTemplateSpec{
			Product:         iamv1.ProductManagedService,
			ServicePurpose:  iamv1.ServicePaaS,
			RoleName:        "ManagedServiceInstallationReader",
			RoleDescription: "Allows the managed service controller to read one explicitly bound service installation.",
			PolicyVersion: iamv1.PolicyVersionReference{
				PolicyID: ceiling.PolicyID, VersionID: ceiling.ID, ContentDigest: ceiling.ContentDigest,
			},
			Workloads: []iamv1.ServiceRoleWorkloadSpec{{
				ResourceKind: iamv1.ResourceServiceInstallation,
				BindAction:   iamv1.ActionManagedServiceInstallationRoleBind,
				UnbindAction: iamv1.ActionManagedServiceInstallationRoleUnbind,
			}},
			MaxSessionDurationSeconds: 15 * 60,
		}
		_, digest, canonicalErr := iamv1.CanonicalizeServiceRoleTemplateSpec(spec)
		if canonicalErr != nil {
			return nil, ErrInvalidPolicyState
		}
		template := iamv1.ServiceRoleTemplate{
			APIVersion: iamv1.APIVersion, Kind: "ServiceRoleTemplate", ID: managedServiceInstallationReaderTemplateID,
			Version: uint64(index + 1), Spec: spec, ContentDigest: digest, Status: iamv1.ServiceRoleTemplateActive,
		}
		if iamv1.CheckServiceRoleTemplate(template, []iamv1.AuthorizationProfile{profiles[index]}) != nil {
			return nil, ErrInvalidPolicyState
		}
		result = append(result, template)
	}
	for _, family := range []struct {
		id                iamv1.ServiceRoleTemplateID
		policy            iamv1.PolicyID
		name, description string
		bind, unbind      iamv1.Action
		revisions         []uint64
	}{
		{paasDeploymentDeliveryReleaseTemplateID, iamv1.SystemPolicyPaaSDeploymentDeliveryRelease,
			"PaaSDeploymentDeliveryRelease", "Replaces the approved component with a release from its pinned repository on one deployment.",
			iamv1.ActionPaaSDeliveryReleaseBind, iamv1.ActionPaaSDeliveryReleaseUnbind, []uint64{17}},
		{paasDeploymentDeliveryRollbackTemplateID, iamv1.SystemPolicyPaaSDeploymentDeliveryRollback,
			"PaaSDeploymentDeliveryRollback", "Restores a previously approved generation of one deployment without creating a new revision.",
			iamv1.ActionPaaSDeliveryRollbackBind, iamv1.ActionPaaSDeliveryRollbackUnbind, []uint64{17}},
		{paasDeploymentDeliveryObserverTemplateID, iamv1.SystemPolicyPaaSDeploymentDeliveryObserver,
			"PaaSDeploymentDeliveryObserver", "Checks the state of one approved deployment without listing, deploying or rolling back.",
			iamv1.ActionPaaSDeliveryBind, iamv1.ActionPaaSDeliveryUnbind, []uint64{16, 17}},
		{devOpsRouteBuildClaimTemplateID, iamv1.SystemPolicyDevOpsRouteBuildClaim,
			"DevOpsRouteBuildClaim", "Claims a mainline build for one approved delivery route without publishing or deploying.",
			iamv1.ActionDevOpsRouteBuildClaimBind, iamv1.ActionDevOpsRouteBuildClaimUnbind, []uint64{9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRouteBuildReceiptTemplateID, iamv1.SystemPolicyDevOpsRouteBuildReceipt,
			"DevOpsRouteBuildReceipt", "Records a signed mainline build result for one approved delivery route without publishing or deploying.",
			iamv1.ActionDevOpsRouteBuildReceiptBind, iamv1.ActionDevOpsRouteBuildReceiptUnbind, []uint64{9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRouteHostingReleaseTemplateID, iamv1.SystemPolicyDevOpsRouteHostingRelease,
			"DevOpsRouteHostingRelease", "Requests one authorized deployment of the selected published artifact on a delivery route.",
			iamv1.ActionDevOpsRouteHostingReleaseBind, iamv1.ActionDevOpsRouteHostingReleaseUnbind, []uint64{12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRouteHostingRollbackTemplateID, iamv1.SystemPolicyDevOpsRouteHostingRollback,
			"DevOpsRouteHostingRollback", "Requests the confirmed return to the previous revision on one authorized delivery route.",
			iamv1.ActionDevOpsRouteHostingRollbackBind, iamv1.ActionDevOpsRouteHostingRollbackUnbind, []uint64{12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRouteHostingObserverTemplateID, iamv1.SystemPolicyDevOpsRouteHostingObserver,
			"DevOpsRouteHostingObserver", "Requests one approved deployment observation for a published artifact without deployment authority.",
			iamv1.ActionDevOpsRouteHostingObserveBind, iamv1.ActionDevOpsRouteHostingObserveUnbind, []uint64{11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRoutePublicationReadTemplateID, iamv1.SystemPolicyDevOpsRoutePublicationRead,
			"DevOpsRoutePublicationRead", "Verifies an immutable OCI publication for one approved delivery route without deploying.",
			iamv1.ActionDevOpsRoutePublicationReadBind, iamv1.ActionDevOpsRoutePublicationReadUnbind, []uint64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRoutePublicationWriteTemplateID, iamv1.SystemPolicyDevOpsRoutePublicationWrite,
			"DevOpsRoutePublicationWrite", "Uploads the verified build to the approved repository for one approved delivery route without deploying.",
			iamv1.ActionDevOpsRoutePublicationWriteBind, iamv1.ActionDevOpsRoutePublicationWriteUnbind, []uint64{10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRouteHeartbeatTemplateID, iamv1.SystemPolicyDevOpsRouteHeartbeat,
			"DevOpsRouteHeartbeat", "Renews signed readiness for a single previously approved DevOps delivery route.",
			iamv1.ActionDevOpsRouteHeartbeatBind, iamv1.ActionDevOpsRouteHeartbeatUnbind, []uint64{8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsRouteObserverTemplateID, iamv1.SystemPolicyDevOpsRouteObserver,
			"DevOpsRouteObserver", "Reads one approved DevOps delivery route without publishing or deploying.",
			iamv1.ActionDevOpsRouteBind, iamv1.ActionDevOpsRouteUnbind, []uint64{7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsPoolObserverTemplateID, iamv1.SystemPolicyDevOpsPoolObserver,
			"DevOpsPoolObserver", "Reads capacity and status of one explicitly delegated DevOps executor pool.",
			iamv1.ActionDevOpsExecutorPoolRoleBind, iamv1.ActionDevOpsExecutorPoolRoleUnbind, []uint64{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsPoolHeartbeatTemplateID, iamv1.SystemPolicyDevOpsPoolHeartbeat,
			"DevOpsPoolHeartbeat", "Renews signed capacity for one explicitly delegated DevOps executor pool.",
			iamv1.ActionDevOpsExecutorPoolHeartbeatBind, iamv1.ActionDevOpsExecutorPoolHeartbeatUnbind, []uint64{4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsPoolClaimTemplateID, iamv1.SystemPolicyDevOpsPoolClaim,
			"DevOpsPoolClaim", "Claims MR verification work in one explicitly delegated DevOps executor pool.",
			iamv1.ActionDevOpsExecutorPoolClaimBind, iamv1.ActionDevOpsExecutorPoolClaimUnbind, []uint64{5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
		{devOpsPoolReceiptTemplateID, iamv1.SystemPolicyDevOpsPoolReceipt,
			"DevOpsPoolReceipt", "Submits signed MR verification receipts in one explicitly delegated DevOps executor pool.",
			iamv1.ActionDevOpsExecutorPoolReceiptBind, iamv1.ActionDevOpsExecutorPoolReceiptUnbind, []uint64{5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}},
	} {
		for index, revision := range family.revisions {
			item, err := workloadServiceRole(family.id, family.policy, uint64(index+1), revision, family.name, family.description, family.bind, family.unbind)
			if err != nil {
				return nil, err
			}
			result = append(result, item)
		}
	}
	return result, nil
})

// Each version is pinned to its original profile. A profile advance
// must preserve the original ceiling for existing consent.
func workloadServiceRole(id iamv1.ServiceRoleTemplateID, policy iamv1.PolicyID, version, revision uint64, name, description string, bind, unbind iamv1.Action) (iamv1.ServiceRoleTemplate, error) {
	workload, ok := iamv1.LookupActionDefinition(bind)
	if !ok {
		return iamv1.ServiceRoleTemplate{}, ErrInvalidPolicyState
	}
	var profiles []iamv1.AuthorizationProfile
	for _, p := range append(iamv1.HistoricalAuthorizationProfiles(), iamv1.AllAuthorizationProfiles()...) {
		if p.Product == workload.Product && p.Revision == revision {
			profiles = append(profiles, p)
		}
	}
	if len(profiles) != 1 {
		return iamv1.ServiceRoleTemplate{}, ErrInvalidPolicyState
	}
	ceiling, err := systemPolicyVersion(policy, profiles)
	if err != nil || ceiling.Compilation == nil || len(ceiling.Compilation.Profiles) != 1 ||
		ceiling.Compilation.Profiles[0].Product != workload.Product || ceiling.Compilation.Profiles[0].Revision != revision {
		return iamv1.ServiceRoleTemplate{}, ErrInvalidPolicyState
	}
	spec := iamv1.ServiceRoleTemplateSpec{
		Product: workload.Product, ServicePurpose: workload.CallingService,
		RoleName: name, RoleDescription: description,
		PolicyVersion: iamv1.PolicyVersionReference{PolicyID: ceiling.PolicyID, VersionID: ceiling.ID, ContentDigest: ceiling.ContentDigest},
		Workloads: []iamv1.ServiceRoleWorkloadSpec{{ResourceKind: workload.ResourceKind,
			BindAction: bind, UnbindAction: unbind}},
		MaxSessionDurationSeconds: iamv1.MinRoleSessionDurationSeconds,
	}
	_, digest, err := iamv1.CanonicalizeServiceRoleTemplateSpec(spec)
	template := iamv1.ServiceRoleTemplate{APIVersion: iamv1.APIVersion, Kind: "ServiceRoleTemplate", ID: id,
		Version: version, Spec: spec, ContentDigest: digest, Status: iamv1.ServiceRoleTemplateActive}
	if err != nil || iamv1.CheckServiceRoleTemplate(template, profiles) != nil {
		return iamv1.ServiceRoleTemplate{}, ErrInvalidPolicyState
	}
	return template, nil
}

func builtInServiceRolePolicyVersions() ([]iamv1.PolicyVersion, []iamv1.AuthorizationProfile, error) {
	currentProfile, found := iamv1.LookupAuthorizationProfile(iamv1.ProductManagedService)
	if !found || currentProfile.Revision != managedServiceInstallationReaderCurrentProfileRevision {
		return nil, nil, ErrInvalidPolicyState
	}
	profiles := make([]iamv1.AuthorizationProfile, 0, 3)
	for _, revision := range managedServiceInstallationReaderHistoricalProfileRevisions {
		var historical iamv1.AuthorizationProfile
		for _, candidate := range iamv1.HistoricalAuthorizationProfiles() {
			if candidate.Product == iamv1.ProductManagedService && candidate.Revision == revision {
				historical = candidate
				break
			}
		}
		if historical.Product == "" || historical.Revision >= currentProfile.Revision {
			return nil, nil, ErrInvalidPolicyState
		}
		profiles = append(profiles, historical)
	}
	profiles = append(profiles, currentProfile)
	policies := make([]iamv1.PolicyVersion, 0, len(profiles))
	for _, profile := range profiles {
		version, err := systemPolicyVersion(iamv1.SystemPolicyManagedServiceInstallationReader,
			[]iamv1.AuthorizationProfile{profile})
		if err != nil {
			return nil, nil, err
		}
		policies = append(policies, version)
	}
	return policies, profiles, nil
}

func cloneServiceRoleTemplates(values []iamv1.ServiceRoleTemplate) []iamv1.ServiceRoleTemplate {
	result := slices.Clone(values)
	for index := range result {
		result[index].Spec.Workloads = slices.Clone(result[index].Spec.Workloads)
	}
	return result
}
