# FEAT-010 adoption decisions

Donor `legacyPaas` at `69336e51f94fa98f6aa278fa4c62382e224dbeaf`
from [the fixed source register](sources.yaml).

| Slice under `app/service/paas` | Decision | Reason |
| --- | --- | --- |
| `internal/composition/controlplane/production_components.go` | REJECT | Direct control-plane composition of product repositories and execution couples deployment to the platform. |
| `internal/datalifecycle/contract/c1definitioncatalog/catalog.go` | REFERENCE | Closed catalog validation is useful. Its retention definitions have no installation authority or product release identity. |

MATRIX at `ad5b35e2ddddd0262b8aa6924ba41cedf9095f32`.

| Slice | Decision | Reason |
| --- | --- | --- |
| `app/adapter/managedservice/localcontainer` | REUSE | Keep tenant ownership, reconciliation, protected credentials, the private network and the TLS endpoint relay. |
| `api/adapter/managedservice/v1/bindings.go`, installation topology and `deploy/releasebuild` | ADAPT | Bind one signed engine to a reviewed endpoint and a private store image without exposing the store as a second subscription. |
| Gitea and Zot product bindings | REFERENCE | Explicit selection preserves existing product inventories. |
| Default engine selection and use of a control-plane database as a product store | REJECT | Installing a host cannot opt a tenant into a new identity product or grant access to platform data. |
