package authority

import (
	"reflect"
	"slices"
	"testing"

	iamv1 "github.com/xiak/matrix/api/iam/v1"
)

func TestServiceRoleTemplateCatalogBindsAnExactLeastPrivilegePolicyVersion(t *testing.T) {
	templates, err := BuiltInServiceRoleTemplates()
	index := slices.IndexFunc(templates, func(item iamv1.ServiceRoleTemplate) bool { return item.Spec.Product == iamv1.ProductManagedService })
	if err != nil || index < 0 {
		t.Fatal("release-owned service role template catalog is invalid", err)
	}
	template := templates[index]
	ceiling, err := SystemPolicyVersion(iamv1.SystemPolicyManagedServiceInstallationReader)
	if err != nil || iamv1.CheckServiceRoleTemplate(template, iamv1.AllAuthorizationProfiles()) != nil || template.Status != iamv1.ServiceRoleTemplateActive ||
		template.Version != 3 ||
		template.Spec.Product != iamv1.ProductManagedService || template.Spec.ServicePurpose != iamv1.ServicePaaS ||
		template.Spec.RoleName != "ManagedServiceInstallationReader" || template.Spec.RoleDescription == "" ||
		template.Spec.PolicyVersion != (iamv1.PolicyVersionReference{PolicyID: ceiling.PolicyID, VersionID: ceiling.ID, ContentDigest: ceiling.ContentDigest}) ||
		!slices.Equal(template.Spec.Workloads, []iamv1.ServiceRoleWorkloadSpec{{
			ResourceKind: iamv1.ResourceServiceInstallation,
			BindAction:   iamv1.ActionManagedServiceInstallationRoleBind,
			UnbindAction: iamv1.ActionManagedServiceInstallationRoleUnbind,
		}}) ||
		template.Spec.MaxSessionDurationSeconds != 15*60 {
		t.Fatal("template lost its exact product, service, policy, workload or session ceiling")
	}
	if len(ceiling.Document.Statements) != 1 ||
		!slices.Equal(ceiling.Document.Statements[0].Actions, []iamv1.Action{iamv1.ActionManagedServiceInstallationRead}) ||
		!slices.Equal(ceiling.Document.Statements[0].Resources, []iamv1.PolicyResourceSelector{{
			Kind: iamv1.ResourceServiceInstallation, Match: iamv1.PolicyResourceAnyInAuthority,
		}}) {
		t.Fatal("service role policy ceiling includes authority outside installation read")
	}
}

func TestServiceRoleTemplateArchivePreservesPublishedConsentWithoutPublishingItAsCurrent(t *testing.T) {
	directory, err := BuiltInServiceRoleTemplates()
	archive, archiveErr := BuiltInServiceRoleTemplateArchive()
	policies, profiles, policyErr := builtInServiceRolePolicyVersions()
	if err != nil || archiveErr != nil || policyErr != nil || len(directory) != 5 || len(archive) != 14 || len(policies) != 3 {
		t.Fatal("service role template archive is unavailable", err, archiveErr, policyErr)
	}
	if !slices.ContainsFunc(archive, func(item iamv1.ServiceRoleTemplate) bool {
		return item.ID == devOpsPoolObserverTemplateID && item.Version == 1 && item.ContentDigest == "sha256:2f74549b5539f6cd48c5f188b5a788a0a09fde30f75989a90a423febabcc9a69"
	}) {
		t.Fatal("lost the original DevOps observer consent")
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsPoolObserverTemplateID:  "sha256:2e683ed58eb2d4bd53219cd6fc62d15817168e50ad7a7eb5eee23c4aada66a26",
		devOpsPoolHeartbeatTemplateID: "sha256:b8ae7fcbd288acdd9c048f6c2de6b79ace2a6a17131455fbaf87aed700f83611",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 4 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsPoolClaimTemplateID:     "sha256:555c68a39a5876936321df2fdf87f3e20c2e4a17876739e27307b54ce4167dc7",
		devOpsPoolReceiptTemplateID:   "sha256:6f7953f220016e8316a1287d506c6715192eee339fd869788ba0b78a246008a8",
		devOpsPoolHeartbeatTemplateID: "sha256:10c58dcf95ba84e768d3e544bdb97cc44c79af65857022d4bb6ea49897f150b8",
		devOpsPoolObserverTemplateID:  "sha256:a5d2c357c63ba0c4f76253fcbcc34256df4605ee17f459c85b3006e52bd32c3a",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 5 consent changed or offered to new callers for %s", id)
		}
	}
	archive = slices.DeleteFunc(archive, func(item iamv1.ServiceRoleTemplate) bool { return item.Spec.Product != iamv1.ProductManagedService })
	directory = slices.DeleteFunc(directory, func(item iamv1.ServiceRoleTemplate) bool { return item.Spec.Product != iamv1.ProductManagedService })
	if len(archive) != 3 || len(directory) != 1 {
		t.Fatal("lost managed service archive")
	}
	if !reflect.DeepEqual(archive[2], directory[0]) {
		t.Fatal("directory did not select the current immutable template")
	}
	for index, template := range archive {
		policy := policies[index]
		if template.ID != directory[0].ID || template.Version != uint64(index+1) ||
			template.Status != iamv1.ServiceRoleTemplateActive ||
			template.Spec.PolicyVersion != (iamv1.PolicyVersionReference{PolicyID: policy.PolicyID,
				VersionID: policy.ID, ContentDigest: policy.ContentDigest}) ||
			policy.Compilation == nil || len(policy.Compilation.Profiles) != 1 ||
			policy.Compilation.Profiles[0].Product != iamv1.ProductManagedService ||
			policy.Compilation.Profiles[0].Revision != profiles[index].Revision {
			t.Fatal("service role version lost its exact policy/profile lineage")
		}
	}
	// Version 2 is retained by the fixed IAM86 predecessor and real consent.
	// Adding the USER-only dependency Use action must not rewrite this ceiling.
	if profiles[0].Revision != 4 || profiles[1].Revision != 7 || profiles[2].Revision <= 7 ||
		archive[1].ContentDigest != "sha256:88631b8f2a7de9df63ec417ad7453454aa88eaa6a2ee9b86297558e2bc372e0f" ||
		archive[2].ContentDigest == archive[1].ContentDigest {
		t.Fatal("published service role consent changed when the Profile advanced")
	}
}

func TestDevOpsPoolRolesAreSinglePurpose(t *testing.T) {
	templates, err := BuiltInServiceRoleTemplates()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		id                   iamv1.ServiceRoleTemplateID
		version              uint64
		action, bind, unbind iamv1.Action
	}{
		{devOpsPoolObserverTemplateID, 4, iamv1.ActionDevOpsExecutorPoolDiscover, iamv1.ActionDevOpsExecutorPoolRoleBind, iamv1.ActionDevOpsExecutorPoolRoleUnbind},
		{devOpsPoolHeartbeatTemplateID, 3, iamv1.ActionDevOpsExecutorPoolHeartbeat, iamv1.ActionDevOpsExecutorPoolHeartbeatBind, iamv1.ActionDevOpsExecutorPoolHeartbeatUnbind},
		{devOpsPoolClaimTemplateID, 2, iamv1.ActionDevOpsExecutorPoolClaim, iamv1.ActionDevOpsExecutorPoolClaimBind, iamv1.ActionDevOpsExecutorPoolClaimUnbind},
		{devOpsPoolReceiptTemplateID, 2, iamv1.ActionDevOpsExecutorPoolReceipt, iamv1.ActionDevOpsExecutorPoolReceiptBind, iamv1.ActionDevOpsExecutorPoolReceiptUnbind},
	} {
		index := slices.IndexFunc(templates, func(item iamv1.ServiceRoleTemplate) bool { return item.ID == want.id })
		if index < 0 {
			t.Fatal("missing pool consent", want.id)
		}
		template := templates[index]
		ceiling, err := SystemPolicyVersion(template.Spec.PolicyVersion.PolicyID)
		if err != nil || template.Version != want.version || template.Spec.Product != iamv1.ProductDevOps || template.Spec.ServicePurpose != iamv1.ServiceDevOps ||
			template.Spec.MaxSessionDurationSeconds != 60 || template.Spec.PolicyVersion.VersionID != ceiling.ID ||
			template.Spec.PolicyVersion.ContentDigest != ceiling.ContentDigest || len(ceiling.Document.Statements) != 1 ||
			!slices.Equal(ceiling.Document.Statements[0].Actions, []iamv1.Action{want.action}) ||
			!slices.Equal(template.Spec.Workloads, []iamv1.ServiceRoleWorkloadSpec{{ResourceKind: iamv1.ResourceDevOpsExecutorPool, BindAction: want.bind, UnbindAction: want.unbind}}) {
			t.Fatal("expanded pool delegation", want.id, err)
		}
	}
}

func TestServiceRoleTemplateCatalogReturnsIsolatedCopies(t *testing.T) {
	first, err := BuiltInServiceRoleTemplates()
	if err != nil {
		t.Fatal(err)
	}
	first[0].Spec.Workloads[0].ResourceKind = iamv1.ResourceApplication
	second, err := BuiltInServiceRoleTemplates()
	if err != nil || second[0].Spec.Workloads[0].ResourceKind != iamv1.ResourceDevOpsExecutorPool {
		t.Fatal("caller mutation changed the release-owned service role template")
	}
}
