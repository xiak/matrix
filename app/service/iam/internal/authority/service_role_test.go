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
	if err != nil || archiveErr != nil || policyErr != nil || len(directory) != 17 || len(archive) != 175 || len(policies) != 3 {
		t.Fatal("service role template archive is unavailable", err, archiveErr, policyErr)
	}
	if !slices.ContainsFunc(archive, func(item iamv1.ServiceRoleTemplate) bool {
		return item.ID == paasDeploymentDeliveryObserverTemplateID && item.Version == 1 && item.ContentDigest == "sha256:a9d7af353185df7e0596bf8cbe370c612db82cc61e12aca1dd7b19c12b664dc6"
	}) {
		t.Fatal("legacy deployment read grant changed")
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
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsPoolClaimTemplateID:     "sha256:fc6278a7d3dd35da3dd007a4e79c90dda58212196a165876590eea078fc02002",
		devOpsPoolHeartbeatTemplateID: "sha256:a7c03cb25a24d0de0d18ee6df3ccbfd8f569694f879ace3b056241a38a5e2730",
		devOpsPoolObserverTemplateID:  "sha256:e4cccc8552c45ccfacc9c1b2deb83fd8e016d5e2af562b438f375fa5efda548f",
		devOpsPoolReceiptTemplateID:   "sha256:2fde6672661d83b93741d1594fce40b6e984ac8a8e1aa4032b4bc9601fb131f4",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 6 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteObserverTemplateID: "sha256:273f2e9de6cf0d9ac2b00b05e9885d96b8b01898678a01391af1b3f07bff7a17",
		devOpsPoolClaimTemplateID:     "sha256:58045520a5b9915be4b2e3d8c55c4fb09ce19bd7e8303f76f97234ace4f34594",
		devOpsPoolHeartbeatTemplateID: "sha256:3fd0b0f82ab2f06893de6d350e191da8992c9d91a20f9384f04cdf425b65b2fb",
		devOpsPoolObserverTemplateID:  "sha256:a7348e4d1f255d9d9513ee6da3312240ecbed6fb349add08b39c13737ca86a83",
		devOpsPoolReceiptTemplateID:   "sha256:c913ba12a3c61fb2a562d7d1cd48454ef1a51058c1779e24ac686baf56316c4f",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 7 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteHeartbeatTemplateID: "sha256:a5f860ab82b4a56829e5a336e92c5488c89fc3fb616b6613d5d70e6f9eb0a999",
		devOpsRouteObserverTemplateID:  "sha256:8951a7ff9a81c1cc4ce72a1b099d0c5442ea4822011bed78547ecb91ab9542d8",
		devOpsPoolClaimTemplateID:      "sha256:91d6563deeac6945f0d31a73b5e8de3311e7b26dcea148f81616ca2a32f8e8fc",
		devOpsPoolHeartbeatTemplateID:  "sha256:411aef094d12c18649c46c9a8f42ff79afec6b08cdcdec3e70f7b929ce9dcfcd",
		devOpsPoolObserverTemplateID:   "sha256:a7cbcea9b2e4a082af85507cab025c94da093e8d9c36f4835be928941093522d",
		devOpsPoolReceiptTemplateID:    "sha256:550270fdda04fb00908a3299a392a62ddd479e02c7ced94c589dbc77b694e5a1",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 8 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:   "sha256:180d66dd9dda5098b239792dea85d13923f8e737db362cca165ab37e9ca92478",
		devOpsRouteBuildReceiptTemplateID: "sha256:6cfd338f74c0d3d926ef0bc827aafe98aed0c9310dff130ca960a7903b8122cb",
		devOpsRouteHeartbeatTemplateID:    "sha256:0c75d7c50546ab309df449edd768f86509e870975bc7f1c8feeb446fc2f7eeb5",
		devOpsRouteObserverTemplateID:     "sha256:cfd4613b3c8e9c4fc382a553817a99a36144ffd63d13a7bcf2ba4d75cd48996e",
		devOpsPoolClaimTemplateID:         "sha256:bc665081765ed009042150c93102f0f397acc021750c3554f62682adc38721da",
		devOpsPoolHeartbeatTemplateID:     "sha256:ad99811fd0d4b3c155b7d04963812536ee34430bc7cda77632fcd4e6e5badf4e",
		devOpsPoolObserverTemplateID:      "sha256:c59b99d1217ed70cdc7b4745bd6bb26052aeca042bd7282f52c19da0617fda6d",
		devOpsPoolReceiptTemplateID:       "sha256:0572d16df7eca0720add7ad602d7ebc0895f37368d31cb749222a9861d2d15a6",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 9 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:00f6c6c18ac6d60a93927969410d4b65f0c1a16ccb26824ae4b1bab903f39313",
		devOpsRouteBuildReceiptTemplateID:     "sha256:085abc030f6c5c9f98fde678c25649668e1993c8ff99cda09e0d4a812beddb99",
		devOpsRouteHeartbeatTemplateID:        "sha256:6f7fb1e4c5382b081217a3aeddf354664b27c3b0c7f9101e4b1d19f8d027d0fb",
		devOpsRouteObserverTemplateID:         "sha256:467c9e00ee33939b28c30093e336d2fdaa3207d8d13d092aa852c798c9ba1a75",
		devOpsRoutePublicationReadTemplateID:  "sha256:a17965e03681ee10eea8a04534bdd77ffb94553f0c22eab6e74e4fc696a9ff83",
		devOpsRoutePublicationWriteTemplateID: "sha256:587e3cd28c64a978bb52065fc715a9c731c01e3a47e5feff2313836133754f5f",
		devOpsPoolClaimTemplateID:             "sha256:594dfcc86294aa33ed36081f42bb86da3c11bf3be33081fe4280c7ef602c6e93",
		devOpsPoolHeartbeatTemplateID:         "sha256:ee46c3e33e09bf4bdee33df8c781c3243aa779fc4411c2cdc45c7f161b76182a",
		devOpsPoolObserverTemplateID:          "sha256:c9d9063dbd05418a4a6e3a734561a2dc5c103282d778d479dc03fe6732c42327",
		devOpsPoolReceiptTemplateID:           "sha256:0caee1d080d13430e3b6ce505b5efbfdf1ff022d72701b32e0f742b6fd1f5522",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 10 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:6ccaf1877cc18ce392f852099d45c5551df43db5633c10cec568e029cfeb0fcd",
		devOpsRouteBuildReceiptTemplateID:     "sha256:39ee47052761e632452dc97096cad545f7d1a205a999017ce486ae059dd1caaf",
		devOpsRouteHeartbeatTemplateID:        "sha256:322d90551eeeba323ee7920c309722eea687f6728cec77ac3b821ac2aa67b9dc",
		devOpsRouteHostingObserverTemplateID:  "sha256:347248213305d9eb03dd759ed5d02224d6671ac298e328edcc743ad51ee84da1",
		devOpsRouteObserverTemplateID:         "sha256:582565f047d507e26cbe3d6fc851f6516768046d838b06701ed0f71a2fdd50fa",
		devOpsRoutePublicationReadTemplateID:  "sha256:afd938c9257eda88fc7775c94755c781eb87501c361b61dcfa02e335ee1e0711",
		devOpsRoutePublicationWriteTemplateID: "sha256:a28f926bf66130ec1cc092c43311994b1ff2e27716aec9581618c3bb8d64daa1",
		devOpsPoolClaimTemplateID:             "sha256:5e55db71fedb5d3d0731b6271b450d817d2f969a0a827a201c4c7f31fafe4bd0",
		devOpsPoolHeartbeatTemplateID:         "sha256:f45f657cadcd167beafa439650e3f8ae3b78b7495b4eb88d5f032510d91f252a",
		devOpsPoolObserverTemplateID:          "sha256:3b47391f975415dc73908d16785c6bf2a57a5ac3bfb11a597af6883dccd72d43",
		devOpsPoolReceiptTemplateID:           "sha256:bb666ccf76e34c0c0ffea2c8f67af314e059b0a83f7e4337071a583a79c86be4",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 11 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:6890b0f2ff9c7d85e59d9605a6abe4768847af2e97e570cc9fafa0fb3b75ec14",
		devOpsRouteBuildReceiptTemplateID:     "sha256:2f0d8e22be5f44ae294b58945defc05cdfc0a0af34cf34a0b20ec0d37104556e",
		devOpsRouteHeartbeatTemplateID:        "sha256:114d9dcc28e48e2df102224ebb23c96a0bbdc476596f23efe951c8ca5b3c717b",
		devOpsRouteHostingObserverTemplateID:  "sha256:6db392789be25430361713f5e85b2d506ab86ba55770a532e579d055abf27c86",
		devOpsRouteHostingReleaseTemplateID:   "sha256:a857291e4dd1ab2f6c4f120746b09913e9b42f2f9be1e1cccaf0b6f1883031cb",
		devOpsRouteHostingRollbackTemplateID:  "sha256:43ccceeeb11a76d641c34e2dcf6983072c768799125b2a227957f5bfd6a5bb27",
		devOpsRouteObserverTemplateID:         "sha256:72ceb0810b1f03d92b6b3345b4b016b35c729ace1f9f186ce29726dbccf66f17",
		devOpsRoutePublicationReadTemplateID:  "sha256:37cb1a94b1c2d24459dd23433b70a14889a20d9af1cf09c0c65fb74b22bb5d23",
		devOpsRoutePublicationWriteTemplateID: "sha256:56bcc22cb69748685b0aa89c6dd3d7e3c2e1b7c9de504fad117d38c451f0f7b7",
		devOpsPoolClaimTemplateID:             "sha256:4d54a7d0ec711b83f4e9e64efd247a59cbd23f7d6a85ba664a0d84e1fb580dd1",
		devOpsPoolHeartbeatTemplateID:         "sha256:37aea6dbb1f80c094c4938c9095f87d8eb0494f4f375af833a63e3b4d2bd0096",
		devOpsPoolObserverTemplateID:          "sha256:3527553a19d0c17a66b6f4f87595a6bf1cb098bb7ffe6e06d20dc42df86e599d",
		devOpsPoolReceiptTemplateID:           "sha256:2a1a23932a98d469c56383b4ce386a4e45664951d8338bcd7fd12b395ca5fa44",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 12 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:a7269bdc68142d52a954dbe6aeafad4f2fa010a8d4fed98a1e0285d5f7de0531",
		devOpsRouteBuildReceiptTemplateID:     "sha256:037f6c066f1cf03f1bd7e017ac35ad5259e4ed1918317e1a5488197ae820d809",
		devOpsRouteHeartbeatTemplateID:        "sha256:3df3fc5ef9381e136980862a4c36d5e738291758f02f200795864127e940953e",
		devOpsRouteHostingObserverTemplateID:  "sha256:c65342d6dd7caa55d72b75d8561be3fdbfb95e7999ce62d6b762f0b2f8483bed",
		devOpsRouteHostingReleaseTemplateID:   "sha256:699629d7e2062bd2bf273641f78318432abff170429d4a6f172e64acfe15f566",
		devOpsRouteHostingRollbackTemplateID:  "sha256:08dec83346400bb2a1d649a49a143a8442b1dd96c765c0f494be0bef767f9aa5",
		devOpsRouteObserverTemplateID:         "sha256:81d7184f4640a20eadd270db734f31c3566ea447d4ef98c8e9bee4e8960099fc",
		devOpsRoutePublicationReadTemplateID:  "sha256:5ad0181e5bc68dcc5d96fb9cedcca619e6b9d3eadcb6529e92f5835dbf6e9abc",
		devOpsRoutePublicationWriteTemplateID: "sha256:5715d88cf6da53ae6b2a87352f3d53df30d74aba8d93a8af94e9e04ab761a75d",
		devOpsPoolClaimTemplateID:             "sha256:619d2de45962b4ea0ea504de6f9f2a51a3297c120c0cf9cf293c6d0404158b3b",
		devOpsPoolHeartbeatTemplateID:         "sha256:d8bf2ab69c983991c3c55a02b9240162f6e60097ea4996ac2e5ae5f6df333dc2",
		devOpsPoolObserverTemplateID:          "sha256:0f43628687d110b5043e4bfd2af4bbda7a12dca38fc62a3cb7172684008f47ef",
		devOpsPoolReceiptTemplateID:           "sha256:cc623547b709db733da02f68a56ecc3737603899d5c7845f1a486d9382875cfb",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 13 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:eee12d282b46299f3b85f5448f4c38ab948a6fa3dc7c4f369b6873418784bdbd",
		devOpsRouteBuildReceiptTemplateID:     "sha256:98d206df91f25842721936895073bd4e40067bb14e632fdb6e3d04a20a6d4867",
		devOpsRouteHeartbeatTemplateID:        "sha256:6accfc4a649ee8899e80f785a9939430ad1ba99ad5e31cfb4fd5b8efb49173f9",
		devOpsRouteHostingObserverTemplateID:  "sha256:e9a578f3d133780720cb77a086cc086167c144803ab82e716e17e50f5fafccce",
		devOpsRouteHostingReleaseTemplateID:   "sha256:c502e931b44dabea1ca7ee8f1317d41e1cb6377e389fe4d3fbf61fc0df427b40",
		devOpsRouteHostingRollbackTemplateID:  "sha256:aae1a9b0b8fb14de7869a5e9c67bedc4828f96702fba23cdba4dd2a166a4a807",
		devOpsRouteObserverTemplateID:         "sha256:7278c0690d236d0f7409080e722b3cb2063857c165b0516d140d17e768979491",
		devOpsRoutePublicationReadTemplateID:  "sha256:3b4934b945290fd5e95ce2b94b8ebd26a9aa14b367036e4b4d62b0ca8a1c857d",
		devOpsRoutePublicationWriteTemplateID: "sha256:4066d99cdd335541fb295ee33d819146963d0429e22e5bc48d16b6e9c94ebef8",
		devOpsPoolClaimTemplateID:             "sha256:e0875a2a67c61c7d145919d277ffc7ebe3a7c9cb30dd20c340f2d62f392da32f",
		devOpsPoolHeartbeatTemplateID:         "sha256:ddb56c2478306066fc380eae5b333a0e6145a5420788e0bcfdc3a9e761960350",
		devOpsPoolObserverTemplateID:          "sha256:15ea26580a5e530fe9967e9596ca26f78a3066966b4616e6b66da3c6fb8d4665",
		devOpsPoolReceiptTemplateID:           "sha256:d002a9014f3f4a232c90be7e57188641ca77e8831aaab39006d38551baf44e29",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 14 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:b3edd664ea3494670218e0e85bdec1f8c3664dd406146b48504eb79b22c8518b",
		devOpsRouteBuildReceiptTemplateID:     "sha256:748501c619a681042cf89e49bd123adf211f45562d18ef0f2098abe13ea964a6",
		devOpsRouteHeartbeatTemplateID:        "sha256:ae82d421997d188ba74e51d9f2084585866bc705feb7fadf68fdd5c9cac21cee",
		devOpsRouteHostingObserverTemplateID:  "sha256:7f0ae6a0b9bcfdda94a987499249a6fa84d726d262b1d9ed70908ac355b9dd48",
		devOpsRouteHostingReleaseTemplateID:   "sha256:07367f81de422793adc97f6ef06507425061afe49bc595a1787e36bac91140d0",
		devOpsRouteHostingRollbackTemplateID:  "sha256:95125f14e94ff4d56696450fc13548bade8dad0edc85b1a4c5dfd43e6b06b105",
		devOpsRouteObserverTemplateID:         "sha256:226cf3db0b2b94e8ff206477e8b61d44faf6198772e9f4bba0129cd10f9a8971",
		devOpsRoutePublicationReadTemplateID:  "sha256:6104792d52a6f6abb20412b9c936b1c875eb9a34c0f9da6c3f013d0442b2ff13",
		devOpsRoutePublicationWriteTemplateID: "sha256:29278459b999400f874040fdd82e21c2ea1705578edbbfa2ea491fa7d94135ad",
		devOpsPoolClaimTemplateID:             "sha256:73bf553f7f80e4406c5c71dcc2ca142889208b645ec95fa9254deace1391a4e2",
		devOpsPoolHeartbeatTemplateID:         "sha256:2c2e2d23161568aa23fdbf56d1029659bb8a4d04554a7b78733a16ecc988906e",
		devOpsPoolObserverTemplateID:          "sha256:6b6b2647dac3310e2c6609a1dccb9b5a7e7be1ccba8ac71208681fdb31636e1c",
		devOpsPoolReceiptTemplateID:           "sha256:99cfe5e2b0cc719cc6d2343bb4ae573ba3095026d783cbff0035b3b356176297",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 15 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:563a27ad53b45e57e3ebce975c2a8c786c305c50e9107a4d53febe0954f7a403",
		devOpsRouteBuildReceiptTemplateID:     "sha256:f50f38d9354756dae41dc1ca40c1d447183815222bb2ee5d02e34b688399696f",
		devOpsRouteHeartbeatTemplateID:        "sha256:c0ee855f1a2c24e73dc6ea0a8e746c493baf04de623e5aa7703d94a8b18d2302",
		devOpsRouteHostingObserverTemplateID:  "sha256:a5159e0f43c3e0e6e73c30bf5ec0b5328923a02dd80446fa28f8d3923780d36b",
		devOpsRouteHostingReleaseTemplateID:   "sha256:6b5217de9ff5aac0941c07ef0804a7cfb25e0bf651200ac88df721e5a130fdf4",
		devOpsRouteHostingRollbackTemplateID:  "sha256:b14078e6898c1941b4f8f12c2e5b159dc737ea99fe310771f7a31d7d0cdee90b",
		devOpsRouteObserverTemplateID:         "sha256:639db1d2c34045882c685bdfddacf0a2473fbb39e82dc0f21f2ccf154b6e84b2",
		devOpsRoutePublicationReadTemplateID:  "sha256:9d91e841af2a47067e57e4501a04d9e2fd62dad5a9f88932f97981284aef3634",
		devOpsRoutePublicationWriteTemplateID: "sha256:e30294f057fc97897cad65ba481692ddee07ae76822c2319415cb0cf8cd4b4b0",
		devOpsPoolClaimTemplateID:             "sha256:56d8d7c8ed5b05b345fbd0c90d10d5daf008de018a25580c195af83a1c537e3a",
		devOpsPoolHeartbeatTemplateID:         "sha256:adcfc286ede1bc5261e2376f7794edfd8ad2d6ecae7fe15c95c51ba3e9db8693",
		devOpsPoolObserverTemplateID:          "sha256:0f64968d3b309593f6cab473e5e8d94b4940f9eee4e8519248719ac260dd87c2",
		devOpsPoolReceiptTemplateID:           "sha256:094a04f8399635e95e31cbbe777cc71ca9ec77e78871cc4c13eed65ec9fa6f5b",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 16 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:05c451b43f87ba7a2d10bf46c28044fb9f8b5c413e9831a3b764a0a7a71045e0",
		devOpsRouteBuildReceiptTemplateID:     "sha256:b9496d018177efff2919fce6af01fba3878b1942e94f840d531e927d78820ec9",
		devOpsRouteHeartbeatTemplateID:        "sha256:aa279ec65ea882e7b314d32aba2a72f2de188c369c4a0702033c061cdf216559",
		devOpsRouteHostingObserverTemplateID:  "sha256:39172dbda177bd9c72b554e76a9cdf20b570845df530828d0752f5d6149fe4bf",
		devOpsRouteHostingReleaseTemplateID:   "sha256:7e8838efac9517a068eebd873e65e20ded04b4f7f886287a58f1eb81c9dede24",
		devOpsRouteHostingRollbackTemplateID:  "sha256:f9667004a54558c7420e6cd62fc855f5d40a26c9967457b7371602d685e1b5b7",
		devOpsRouteObserverTemplateID:         "sha256:bbb91fe97014be3b3727b899f16c9063740a068f4ae0e6809b86c043cfe833d1",
		devOpsRoutePublicationReadTemplateID:  "sha256:ed84d5a4dc2576f31b0d01e3d505469a90730ff3e2a7d31ded223be9bebe429f",
		devOpsRoutePublicationWriteTemplateID: "sha256:78d2928c6cb93f7a2ed6022845045d7982bab83a85ceef0350661fc3704913f0",
		devOpsPoolClaimTemplateID:             "sha256:3e24f05de901b2d631dd3011024bbefc4c625dabb599033fceacc38c37af1d5e",
		devOpsPoolHeartbeatTemplateID:         "sha256:9d1ba47190f53520fea47402998cbe671d626d47daff778d8eefa8e713b3921d",
		devOpsPoolObserverTemplateID:          "sha256:acf1809a27a99c2007e07f52f5b4e42d86bc6507c89739a77857840394e1282b",
		devOpsPoolReceiptTemplateID:           "sha256:d92dc05202f57dff7d4c1327dc84aaa710bfa510a364d0c844a8fc907d9ca185",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 17 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:6c148e41a18a8dd85396b400a6598a92a2a9ec749a82642de89016a9d24c9b88",
		devOpsRouteBuildReceiptTemplateID:     "sha256:9a7320ca53c6f5b8052a6365e27dc1e603d0f5da601d44d9be7d73aa217de98e",
		devOpsRouteHeartbeatTemplateID:        "sha256:097929eebc5f698c3a09afe86886574352b2351fff0f8ad00d7d43a0fa8be4f2",
		devOpsRouteHostingObserverTemplateID:  "sha256:69b2bb3de8508e2256782163be19fcc40f648b0f98f5a4a9fd6f5e2e8946d6f3",
		devOpsRouteHostingReleaseTemplateID:   "sha256:e8220d13f4218a1be61fceb0e973e74c364cc015b2c62933646dc1d70c3907ef",
		devOpsRouteHostingRollbackTemplateID:  "sha256:0ba55ddad24f8cfcd6a9fff55249552177561bd56eeb5cb1e3cd49d0b26722c5",
		devOpsRouteObserverTemplateID:         "sha256:f8ff5f449b4ffaf6fe84a3f4f7f018cb8b3497f7f2ff5d296b84ab72d650235d",
		devOpsRoutePublicationReadTemplateID:  "sha256:3d3c95b069ab170a1862ab3a3604e1b3695a1813d083bea17fa97f2da25d8c18",
		devOpsRoutePublicationWriteTemplateID: "sha256:ab57eff3999f4a48b179cd76dede562e576d05e11f01503ce321f227f2fb8051",
		devOpsPoolClaimTemplateID:             "sha256:94fe7c93741bf18c57a0e3f446f1eabb5102acbf5f0bdda150ddb834de5201ec",
		devOpsPoolHeartbeatTemplateID:         "sha256:9597b4dea0abed43222b3b46da83ea9b825e785c22400eec794e0d31541feb46",
		devOpsPoolObserverTemplateID:          "sha256:e2ce16020d89f0f957dbfd4d2bbb7e1ffca7dfb1c218db4abff05b9e8e99c5cf",
		devOpsPoolReceiptTemplateID:           "sha256:707143a36640aa67af0eb677c83bf19e5bceb87a59b1aaad63d6afb8122ea766",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 18 consent changed or offered to new callers for %s", id)
		}
	}
	for id, digest := range map[iamv1.ServiceRoleTemplateID]string{
		devOpsRouteBuildClaimTemplateID:       "sha256:51d1743fd2e18f3604955289784ab58bf2147ba78e477a069a45f24e34e77169",
		devOpsRouteBuildReceiptTemplateID:     "sha256:af6d8d63dd6706a090f3684bdbc4ec8602fed9bb09df63fd9da16f6cf3bcaf1c",
		devOpsRouteHeartbeatTemplateID:        "sha256:88c378cff7ba0ae169dc8234c98337667bae0e6476103d0d0650c5b1050a2ba4",
		devOpsRouteHostingObserverTemplateID:  "sha256:c2b8fa2591890ff9d0d021af83705cf8d55b89a34f96f7ebecdea627d5c1c5ca",
		devOpsRouteHostingReleaseTemplateID:   "sha256:22592f1582c1608c1336e8eb741a8fbe41003a0613f94b7e2fad1d42ce385207",
		devOpsRouteHostingRollbackTemplateID:  "sha256:069ccdd4983eb411ee0fc5c57c6c363c54153ff1613ac441e524aca54dbb5ca7",
		devOpsRouteObserverTemplateID:         "sha256:f55f0c77d53c985407666be6646c3788cdabd0c19cf6041674e6c7ab92d6b2d4",
		devOpsRoutePublicationReadTemplateID:  "sha256:b1881f330534efd20eff5440c5095cafa5af900055dbd9ee5a328c1e843e4318",
		devOpsRoutePublicationWriteTemplateID: "sha256:ef2fbafe6c9007ca991d12ba4654b3cdecee84b6e2939243e11ddacefe0027b6",
		devOpsPoolClaimTemplateID:             "sha256:5a97a63d887f12f8552c25525978ec4839b96f4c58eb6d7cdfa8533ba70afce5",
		devOpsPoolHeartbeatTemplateID:         "sha256:a47db1b0d8a5acc2a338c817e3c32897b195da5eb4c97fa48bd1dc550538e595",
		devOpsPoolObserverTemplateID:          "sha256:97b54cb7818b2bbff6c8ce9bf3a85db31662632016777182f2d63d2c0ccbd620",
		devOpsPoolReceiptTemplateID:           "sha256:7765ea378dfae6423bb2c9a7be0bfa6ea3a8a01bc9271d261fe7cd651a2d5863",
	} {
		previous := func(item iamv1.ServiceRoleTemplate) bool { return item.ID == id && item.ContentDigest == digest }
		if !slices.ContainsFunc(archive, previous) || slices.ContainsFunc(directory, previous) {
			t.Fatalf("profile 19 consent changed or offered to new callers for %s", id)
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

func TestDeliveryServiceRolesAreSinglePurpose(t *testing.T) {
	templates, err := BuiltInServiceRoleTemplates()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		id                   iamv1.ServiceRoleTemplateID
		version              uint64
		resource             iamv1.ResourceKind
		action, bind, unbind iamv1.Action
	}{
		{paasDeploymentDeliveryReleaseTemplateID, 1, iamv1.ResourceDeployment, iamv1.ActionPaaSDeliveryRelease, iamv1.ActionPaaSDeliveryReleaseBind, iamv1.ActionPaaSDeliveryReleaseUnbind},
		{paasDeploymentDeliveryRollbackTemplateID, 1, iamv1.ResourceDeployment, iamv1.ActionPaaSDeliveryRollback, iamv1.ActionPaaSDeliveryRollbackBind, iamv1.ActionPaaSDeliveryRollbackUnbind},
		{paasDeploymentDeliveryObserverTemplateID, 2, iamv1.ResourceDeployment, iamv1.ActionPaaSDeliveryObserve, iamv1.ActionPaaSDeliveryBind, iamv1.ActionPaaSDeliveryUnbind},
		{devOpsRouteBuildClaimTemplateID, 12, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteBuildClaim, iamv1.ActionDevOpsRouteBuildClaimBind, iamv1.ActionDevOpsRouteBuildClaimUnbind},
		{devOpsRouteBuildReceiptTemplateID, 12, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteBuildReceipt, iamv1.ActionDevOpsRouteBuildReceiptBind, iamv1.ActionDevOpsRouteBuildReceiptUnbind},
		{devOpsRoutePublicationReadTemplateID, 11, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRoutePublicationRead, iamv1.ActionDevOpsRoutePublicationReadBind, iamv1.ActionDevOpsRoutePublicationReadUnbind},
		{devOpsRoutePublicationWriteTemplateID, 11, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRoutePublicationWrite, iamv1.ActionDevOpsRoutePublicationWriteBind, iamv1.ActionDevOpsRoutePublicationWriteUnbind},
		{devOpsRouteHostingObserverTemplateID, 10, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteHostingObserve, iamv1.ActionDevOpsRouteHostingObserveBind, iamv1.ActionDevOpsRouteHostingObserveUnbind},
		{devOpsRouteHostingRollbackTemplateID, 9, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteHostingRollback, iamv1.ActionDevOpsRouteHostingRollbackBind, iamv1.ActionDevOpsRouteHostingRollbackUnbind},
		{devOpsRouteHostingReleaseTemplateID, 9, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteHostingRelease, iamv1.ActionDevOpsRouteHostingReleaseBind, iamv1.ActionDevOpsRouteHostingReleaseUnbind},
		{devOpsRouteHeartbeatTemplateID, 13, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteHeartbeat, iamv1.ActionDevOpsRouteHeartbeatBind, iamv1.ActionDevOpsRouteHeartbeatUnbind},
		{devOpsRouteObserverTemplateID, 14, iamv1.ResourceDevOpsDeliveryRoute, iamv1.ActionDevOpsRouteDiscover, iamv1.ActionDevOpsRouteBind, iamv1.ActionDevOpsRouteUnbind},
		{devOpsPoolObserverTemplateID, 18, iamv1.ResourceDevOpsExecutorPool, iamv1.ActionDevOpsExecutorPoolDiscover, iamv1.ActionDevOpsExecutorPoolRoleBind, iamv1.ActionDevOpsExecutorPoolRoleUnbind},
		{devOpsPoolHeartbeatTemplateID, 17, iamv1.ResourceDevOpsExecutorPool, iamv1.ActionDevOpsExecutorPoolHeartbeat, iamv1.ActionDevOpsExecutorPoolHeartbeatBind, iamv1.ActionDevOpsExecutorPoolHeartbeatUnbind},
		{devOpsPoolClaimTemplateID, 16, iamv1.ResourceDevOpsExecutorPool, iamv1.ActionDevOpsExecutorPoolClaim, iamv1.ActionDevOpsExecutorPoolClaimBind, iamv1.ActionDevOpsExecutorPoolClaimUnbind},
		{devOpsPoolReceiptTemplateID, 16, iamv1.ResourceDevOpsExecutorPool, iamv1.ActionDevOpsExecutorPoolReceipt, iamv1.ActionDevOpsExecutorPoolReceiptBind, iamv1.ActionDevOpsExecutorPoolReceiptUnbind},
	} {
		index := slices.IndexFunc(templates, func(item iamv1.ServiceRoleTemplate) bool { return item.ID == want.id })
		if index < 0 {
			t.Fatal("missing pool consent", want.id)
		}
		template := templates[index]
		ceiling, err := SystemPolicyVersion(template.Spec.PolicyVersion.PolicyID)
		product, purpose := iamv1.ProductDevOps, iamv1.ServiceDevOps
		if want.resource == iamv1.ResourceDeployment {
			product, purpose = iamv1.ProductPaaS, iamv1.ServicePaaS
		}
		actions := []iamv1.Action{want.action}
		if want.id == paasDeploymentDeliveryReleaseTemplateID {
			actions = append(actions, iamv1.ActionPaaSDeliveryReleaseRevision)
		}
		if err != nil || template.Version != want.version || template.Spec.Product != product || template.Spec.ServicePurpose != purpose ||
			template.Spec.MaxSessionDurationSeconds != 60 || template.Spec.PolicyVersion.VersionID != ceiling.ID ||
			template.Spec.PolicyVersion.ContentDigest != ceiling.ContentDigest || len(ceiling.Document.Statements) != 1 ||
			!slices.Equal(ceiling.Document.Statements[0].Actions, actions) ||
			!slices.Equal(template.Spec.Workloads, []iamv1.ServiceRoleWorkloadSpec{{ResourceKind: want.resource, BindAction: want.bind, UnbindAction: want.unbind}}) {
			t.Fatal("expanded delivery delegation", want.id, err)
		}
	}
}

func TestServiceRoleTemplateCatalogReturnsIsolatedCopies(t *testing.T) {
	first, err := BuiltInServiceRoleTemplates()
	if err != nil {
		t.Fatal(err)
	}
	original := first[0].Spec.Workloads[0].ResourceKind
	first[0].Spec.Workloads[0].ResourceKind = ""
	second, err := BuiltInServiceRoleTemplates()
	if err != nil || second[0].Spec.Workloads[0].ResourceKind != original {
		t.Fatal("caller mutation changed the release-owned service role template")
	}

	archive, err := BuiltInServiceRoleTemplateArchive()
	if err != nil {
		t.Fatal(err)
	}
	for i := range archive {
		archive[i].ContentDigest = ""
		archive[i].Spec.Workloads[0].BindAction = ""
	}
	fresh, err := BuiltInServiceRoleTemplateArchive()
	if err != nil || len(fresh) != len(archive) {
		t.Fatal("archive read failed", err)
	}
	for _, template := range fresh {
		if err := iamv1.ValidateServiceRoleTemplate(template); err != nil {
			t.Fatalf("caller mutation reached %s v%d: %v", template.ID, template.Version, err)
		}
	}
	heads, err := BuiltInServiceRoleTemplates()
	if err != nil || !reflect.DeepEqual(heads, second) {
		t.Fatal("archive mutation changed the current directory")
	}
}
